package org.example.session20.service.impl;

import org.example.session20.config.JwtTokenProvider;
import org.example.session20.dto.request.LoginRequest;
import org.example.session20.dto.request.RefreshTokenRequest;
import org.example.session20.dto.response.AuthResponse;
import org.example.session20.entity.Employee;
import org.example.session20.entity.Token;
import org.example.session20.repository.EmployeeRepository;
import org.example.session20.repository.TokenRepository;
import org.example.session20.service.AuthService;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

@Service
public class AuthServiceImpl implements AuthService {

    private final AuthenticationManager authenticationManager;
    private final EmployeeRepository employeeRepository;
    private final TokenRepository tokenRepository;
    private final JwtTokenProvider jwtTokenProvider;
    private final PasswordEncoder passwordEncoder;

    public AuthServiceImpl(AuthenticationManager authenticationManager,
                           EmployeeRepository employeeRepository,
                           TokenRepository tokenRepository,
                           JwtTokenProvider jwtTokenProvider,
                           PasswordEncoder passwordEncoder) {
        this.authenticationManager = authenticationManager;
        this.employeeRepository = employeeRepository;
        this.tokenRepository = tokenRepository;
        this.jwtTokenProvider = jwtTokenProvider;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    @Transactional
    public AuthResponse login(LoginRequest loginRequest) {
        // Xác thực
        Authentication authentication = authenticationManager.authenticate(
                new UsernamePasswordAuthenticationToken(
                        loginRequest.getUsername(),
                        loginRequest.getPassword()
                )
        );

        Employee employee = employeeRepository.findByUsername(loginRequest.getUsername())
                .orElseThrow(() -> new RuntimeException("Employee not found"));

        // Tạo tokens
        String accessToken = jwtTokenProvider.generateAccessToken(employee);
        String refreshToken = jwtTokenProvider.generateRefreshToken(employee);

        // Lưu Refresh Token vào database
        Token refreshTokenEntity = Token.builder()
                .tokenValue(refreshToken)
                .tokenType("REFRESH")
                .revoked(false)
                .expired(false)
                .expiryDate(LocalDateTime.now().plusDays(7))
                .employee(employee)
                .build();

        // Lưu Access Token (tùy chọn, để dễ quản lý)
        Token accessTokenEntity = Token.builder()
                .tokenValue(accessToken)
                .tokenType("ACCESS")
                .revoked(false)
                .expired(false)
                .expiryDate(LocalDateTime.now().plusMinutes(15))
                .employee(employee)
                .build();

        tokenRepository.save(refreshTokenEntity);
        tokenRepository.save(accessTokenEntity);

        return AuthResponse.builder()
                .accessToken(accessToken)
                .refreshToken(refreshToken)
                .build();
    }

    @Override
    @Transactional
    public AuthResponse refreshToken(RefreshTokenRequest request) {
        String refreshTokenStr = request.getRefreshToken();

        // Kiểm tra token trong DB
        Token refreshTokenEntity = tokenRepository.findByTokenValue(refreshTokenStr)
                .orElseThrow(() -> new RuntimeException("Refresh token not found"));

        if (refreshTokenEntity.isRevoked() || refreshTokenEntity.isExpired()) {
            throw new RuntimeException("Refresh token is revoked or expired");
        }

        // Lấy employee từ token
        String username = jwtTokenProvider.getUsernameFromToken(refreshTokenStr);
        Employee employee = employeeRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("Employee not found"));

        // Tạo Access Token mới
        String newAccessToken = jwtTokenProvider.generateAccessToken(employee);

        // Lưu Access Token mới
        Token newAccessTokenEntity = Token.builder()
                .tokenValue(newAccessToken)
                .tokenType("ACCESS")
                .revoked(false)
                .expired(false)
                .expiryDate(LocalDateTime.now().plusMinutes(15))
                .employee(employee)
                .build();

        tokenRepository.save(newAccessTokenEntity);

        return AuthResponse.builder()
                .accessToken(newAccessToken)
                .refreshToken(refreshTokenStr) // Giữ refresh token cũ
                .build();
    }

    @Override
    @Transactional
    public void logout(String accessToken) {
        String username = jwtTokenProvider.getUsernameFromToken(accessToken);

        Employee employee = employeeRepository.findByUsername(username)
                .orElseThrow(() -> new RuntimeException("Employee not found"));

        // Lấy tất cả token còn hiệu lực của nhân viên
        List<Token> activeTokens = tokenRepository
                .findByEmployeeIdAndRevokedFalseAndExpiredFalse(employee.getId());

        // Sử dụng Stream API để cập nhật revoked và expired (Yêu cầu của đề bài)
        activeTokens.stream()
                .peek(token -> {
                    token.setRevoked(true);
                    token.setExpired(true);
                })
                .collect(Collectors.toList()); // Trigger stream

        // Hoặc cách ngắn hơn:
        // tokenRepository.revokeAllTokensByEmployee(employee.getId());

        tokenRepository.saveAll(activeTokens);
    }
}