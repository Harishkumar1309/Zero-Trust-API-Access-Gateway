package com.zerogate.management.identity.controller;

import com.zerogate.common.ClientIpResolver;
import com.zerogate.management.identity.service.AuthService;
import com.zerogate.management.security.SecurityContextHelper;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.*;

import java.util.Collections;

@RestController
@RequestMapping("/api/v1/auth")
@Tag(name = "Authentication")
public class AuthController {

    private final AuthService authService;
    private final SecurityContextHelper securityContextHelper;
    private final ClientIpResolver clientIpResolver;

    public AuthController(
            AuthService authService,
            SecurityContextHelper securityContextHelper,
            @Value("${zerogate.security.trusted-proxy-cidrs:127.0.0.1/32,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16}") String trustedProxyCidrs
    ) {
        this.authService = authService;
        this.securityContextHelper = securityContextHelper;
        this.clientIpResolver = new ClientIpResolver(trustedProxyCidrs);
    }

    public record RegisterRequest(
            @NotBlank @Email String email,
            @NotBlank @Size(min = 10, max = 128) String password,
            @NotBlank @Size(max = 120) String fullName
    ) {}

    public record LoginRequest(
            @NotBlank @Email String email,
            @NotBlank String password
    ) {}

    public record RefreshRequest(@NotBlank String refreshToken) {}

    public record LogoutRequest(String refreshToken) {}

    public record ChangePasswordRequest(
            @NotBlank String currentPassword,
            @NotBlank @Size(min = 10, max = 128) String newPassword
    ) {}

    @PostMapping("/register")
    public ResponseEntity<AuthService.AuthResponse> register(
            @Valid @RequestBody RegisterRequest req,
            HttpServletRequest httpReq
    ) {
        return ResponseEntity.status(HttpStatus.CREATED)
                .body(authService.register(req.email(), req.password(), req.fullName(), clientIp(httpReq)));
    }

    @PostMapping("/login")
    public ResponseEntity<AuthService.AuthResponse> login(
            @Valid @RequestBody LoginRequest req,
            HttpServletRequest httpReq
    ) {
        return ResponseEntity.ok(authService.login(req.email(), req.password(), clientIp(httpReq)));
    }

    @PostMapping("/refresh")
    public ResponseEntity<AuthService.AuthResponse> refresh(
            @Valid @RequestBody RefreshRequest req,
            HttpServletRequest httpReq
    ) {
        return ResponseEntity.ok(authService.refresh(req.refreshToken(), clientIp(httpReq)));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@RequestBody(required = false) LogoutRequest req, HttpServletRequest httpReq) {
        authService.logout(req != null ? req.refreshToken() : null, clientIp(httpReq));
        return ResponseEntity.noContent().build();
    }

    @GetMapping("/me")
    public ResponseEntity<AuthService.UserProfile> me() {
        return ResponseEntity.ok(authService.getProfile(securityContextHelper.currentUser().userId()));
    }

    @PostMapping("/change-password")
    public ResponseEntity<Void> changePassword(
            @Valid @RequestBody ChangePasswordRequest req,
            HttpServletRequest httpReq
    ) {
        authService.changePassword(
                securityContextHelper.currentUser().userId(),
                req.currentPassword(),
                req.newPassword(),
                clientIp(httpReq)
        );
        return ResponseEntity.noContent().build();
    }

    private String clientIp(HttpServletRequest req) {
        return clientIpResolver.resolve(
                req.getRemoteAddr(),
                Collections.list(req.getHeaders("X-Forwarded-For")),
                req.getHeader("X-Real-IP")
        );
    }
}
