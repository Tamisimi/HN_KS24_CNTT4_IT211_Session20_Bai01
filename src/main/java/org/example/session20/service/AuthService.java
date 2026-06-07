package org.example.session20.service;

import org.example.session20.dto.request.LoginRequest;
import org.example.session20.dto.request.RefreshTokenRequest;
import org.example.session20.dto.response.AuthResponse;

public interface AuthService {
    AuthResponse login(LoginRequest loginRequest);
    AuthResponse refreshToken(RefreshTokenRequest request);
    void logout(String accessToken);
}