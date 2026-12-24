package com.zerogate.gateway.config;

import com.zerogate.common.SsrfValidator;
import io.netty.resolver.AbstractAddressResolver;
import io.netty.resolver.AddressResolver;
import io.netty.resolver.AddressResolverGroup;
import io.netty.util.concurrent.EventExecutor;
import io.netty.util.concurrent.Promise;
import reactor.core.scheduler.Schedulers;

import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.UnknownHostException;
import java.util.*;

/**
 * Enforces SSRF & DNS-rebinding protection at the actual Netty outbound connection boundary
 * WITHOUT blocking Netty event-loop threads.
 *
 * Blocking DNS resolution is offloaded to Reactor's bounded {@link Schedulers#boundedElastic()}
 * pool. Every resolved IPv4/IPv6 address is validated by {@link SsrfValidator#validateInetAddress}
 * and returned as a pinned {@link InetSocketAddress} directly to Netty (eliminating TOCTOU DNS
 * rebinding while preserving original hostname for HTTP Host and TLS SNI).
 */
public class SsrfSafeAddressResolverGroup extends AddressResolverGroup<InetSocketAddress> {

    private final Set<String> allowedHosts;
    private final boolean allowLoopback;

    public SsrfSafeAddressResolverGroup(Set<String> allowedHosts, boolean allowLoopback) {
        this.allowedHosts = new HashSet<>();
        for (String h : allowedHosts) {
            if (h != null && !h.isBlank()) {
                this.allowedHosts.add(h.trim().toLowerCase(Locale.ROOT));
            }
        }
        this.allowLoopback = allowLoopback;
    }

    @Override
    protected AddressResolver<InetSocketAddress> newResolver(EventExecutor executor) {
        return new AbstractAddressResolver<>(executor) {
            @Override
            protected boolean doIsResolved(InetSocketAddress address) {
                return !address.isUnresolved();
            }

            @Override
            protected void doResolve(InetSocketAddress unresolvedAddress, Promise<InetSocketAddress> promise) {
                doResolveAll(unresolvedAddress, executor.<List<InetSocketAddress>>newPromise()
                        .addListener(f -> {
                            if (f.isSuccess()) {
                                @SuppressWarnings("unchecked")
                                List<InetSocketAddress> list = (List<InetSocketAddress>) f.getNow();
                                if (list == null || list.isEmpty()) {
                                    promise.setFailure(new UnknownHostException("No approved addresses resolved"));
                                } else {
                                    promise.setSuccess(list.get(0));
                                }
                            } else {
                                promise.setFailure(f.cause());
                            }
                        }));
            }

            @Override
            protected void doResolveAll(InetSocketAddress unresolvedAddress, Promise<List<InetSocketAddress>> promise) {
                String rawHost = unresolvedAddress.getHostString();
                if (rawHost == null || rawHost.isBlank()) {
                    promise.setFailure(new UnknownHostException("Blank upstream host rejected"));
                    return;
                }
                String normalized = rawHost.trim().toLowerCase(Locale.ROOT);
                if (normalized.startsWith("[") && normalized.endsWith("]")) {
                    normalized = normalized.substring(1, normalized.length() - 1);
                }
                if (normalized.endsWith(".")) {
                    promise.setFailure(new UnknownHostException("SSRF blocked: trailing dot host '" + rawHost + "'"));
                    return;
                }
                if (!allowedHosts.contains(normalized)) {
                    promise.setFailure(new UnknownHostException(
                            "SSRF blocked at connect boundary: host '" + normalized + "' is not allowlisted"
                    ));
                    return;
                }

                final String targetHost = normalized;
                final int targetPort = unresolvedAddress.getPort();

                // Offload blocking DNS resolution to boundedElastic so Netty event-loop threads never block
                Schedulers.boundedElastic().schedule(() -> {
                    try {
                        InetAddress[] resolved = InetAddress.getAllByName(targetHost);
                        List<InetSocketAddress> safe = new ArrayList<>(resolved.length);
                        for (InetAddress addr : resolved) {
                            SsrfValidator.ValidationResult check = SsrfValidator.validateInetAddress(addr, allowLoopback);
                            if (!check.valid()) {
                                promise.setFailure(new UnknownHostException(
                                        "SSRF/DNS rebinding blocked at connect boundary for '" + targetHost
                                                + "': " + check.reason()
                                ));
                                return;
                            }
                            safe.add(new InetSocketAddress(addr, targetPort));
                        }
                        if (safe.isEmpty()) {
                            promise.setFailure(new UnknownHostException("No safe addresses resolved for '" + targetHost + "'"));
                            return;
                        }
                        promise.setSuccess(safe);
                    } catch (UnknownHostException e) {
                        promise.setFailure(e);
                    } catch (Exception e) {
                        promise.setFailure(new UnknownHostException("DNS resolution failed for '" + targetHost + "'"));
                    }
                });
            }
        };
    }
}
