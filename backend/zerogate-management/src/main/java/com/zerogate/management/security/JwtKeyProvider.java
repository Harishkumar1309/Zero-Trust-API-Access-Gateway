package com.zerogate.management.security;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * Loads RS256 signing keys from configured PEM files outside source control.
 * In production (requireExternalKeys=true), fails fast if key paths are absent.
 * In local development only, generates an ephemeral 2048-bit RSA keypair and
 * exports the public key PEM via Redis snapshot so the reactive gateway verifies tokens.
 */
@Component
public class JwtKeyProvider {

    private final RSAPrivateKey privateKey;
    private final RSAPublicKey publicKey;
    private final String publicKeyPem;

    public JwtKeyProvider(
            @Value("${zerogate.jwt.private-key-path:}") String privateKeyPath,
            @Value("${zerogate.jwt.public-key-path:}") String publicKeyPath,
            @Value("${zerogate.jwt.require-external-keys:false}") boolean requireExternalKeys
    ) {
        try {
            boolean hasPaths = privateKeyPath != null && !privateKeyPath.isBlank()
                    && publicKeyPath != null && !publicKeyPath.isBlank();
            if (hasPaths) {
                this.privateKey = loadPrivateKey(Path.of(privateKeyPath));
                this.publicKey = loadPublicKey(Path.of(publicKeyPath));
                this.publicKeyPem = Files.readString(Path.of(publicKeyPath), StandardCharsets.UTF_8);
            } else if (requireExternalKeys) {
                throw new IllegalStateException(
                        "External RS256 JWT keys (JWT_PRIVATE_KEY_PATH and JWT_PUBLIC_KEY_PATH) are mandatory in production"
                );
            } else {
                KeyPairGenerator gen = KeyPairGenerator.getInstance("RSA");
                gen.initialize(2048);
                KeyPair pair = gen.generateKeyPair();
                this.privateKey = (RSAPrivateKey) pair.getPrivate();
                this.publicKey = (RSAPublicKey) pair.getPublic();
                this.publicKeyPem = toPublicPem(this.publicKey);
            }
        } catch (IllegalStateException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize RS256 JWT key pair", e);
        }
    }

    public RSAPrivateKey getPrivateKey() { return privateKey; }
    public RSAPublicKey getPublicKey() { return publicKey; }
    public String getPublicKeyPem() { return publicKeyPem; }

    private static RSAPrivateKey loadPrivateKey(Path path) throws Exception {
        String pem = Files.readString(path, StandardCharsets.UTF_8)
                .replaceAll("-----BEGIN (.*)PRIVATE KEY-----", "")
                .replaceAll("-----END (.*)PRIVATE KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(pem);
        return (RSAPrivateKey) KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(decoded));
    }

    private static RSAPublicKey loadPublicKey(Path path) throws Exception {
        String pem = Files.readString(path, StandardCharsets.UTF_8)
                .replaceAll("-----BEGIN PUBLIC KEY-----", "")
                .replaceAll("-----END PUBLIC KEY-----", "")
                .replaceAll("\\s+", "");
        byte[] decoded = Base64.getDecoder().decode(pem);
        return (RSAPublicKey) KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(decoded));
    }

    private static String toPublicPem(RSAPublicKey key) {
        String b64 = Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII))
                .encodeToString(key.getEncoded());
        return "-----BEGIN PUBLIC KEY-----\n" + b64 + "\n-----END PUBLIC KEY-----\n";
    }
}
