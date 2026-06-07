package org.example.session20.repository;

import org.example.session20.entity.Token;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import java.util.List;
import java.util.Optional;

public interface TokenRepository extends JpaRepository<Token, Long> {
    Optional<Token> findByTokenValue(String tokenValue);

    List<Token> findByEmployeeIdAndRevokedFalseAndExpiredFalse(Long employeeId);

    @Modifying
    @Query("UPDATE Token t SET t.revoked = true, t.expired = true WHERE t.employee.id = :employeeId")
    void revokeAllTokensByEmployee(Long employeeId);
}