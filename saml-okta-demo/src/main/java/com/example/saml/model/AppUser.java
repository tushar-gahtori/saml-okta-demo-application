package com.example.saml.model;

import lombok.Data;
import lombok.NoArgsConstructor;

import javax.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "app_users")
@Data
@NoArgsConstructor
public class AppUser {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    // Email from the SAML NameID — stable unique identifier per user.
    // Even if the user changes their display name in Okta, the email
    // stays the same so we can always find the existing record.
    @Column(unique = true, nullable = false)
    private String email;

    private String firstName;
    private String lastName;

    // Comma-separated roles e.g. "ROLE_USER,ROLE_ADMIN"
    // Derived from Okta group memberships via SamlUserService.
    private String roles;

    private LocalDateTime firstLoginAt;
    private LocalDateTime lastLoginAt;

    public AppUser(String email, String firstName, String lastName, String roles) {
        this.email = email;
        this.firstName = firstName;
        this.lastName = lastName;
        this.roles = roles;
        this.firstLoginAt = LocalDateTime.now();
        this.lastLoginAt = LocalDateTime.now();
    }
}