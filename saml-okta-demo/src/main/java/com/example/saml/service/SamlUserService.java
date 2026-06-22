package com.example.saml.service;

import com.example.saml.model.AppUser;
import com.example.saml.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.LocalDateTime;
import java.util.List;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
@Slf4j
public class SamlUserService {

    private final UserRepository userRepository;

    @Transactional
    public AppUser resolveUser(Saml2AuthenticatedPrincipal principal) {

        // getFirstAttribute() returns the first value from the SAML attribute.
        // Attribute names must match exactly what you configured in Okta
        // under Attribute Statements (Step 4 of Phase 3).
        String email = principal.getFirstAttribute("email");
        String firstName = principal.getFirstAttribute("firstName");
        String lastName = principal.getFirstAttribute("lastName");

        // getAttribute("groups") is multi-valued — returns List<Object>
        // where each Object is a String representing one Okta group name.
        List<Object> rawGroups = principal.getAttribute("groups");
        String roles = mapGroupsToRoles(rawGroups);

        log.info("Resolving SAML user — email: {}, groups: {}", email, rawGroups);

        return userRepository.findByEmail(email)
                .map(existing -> {
                    // User exists — update roles in case Okta group memberships
                    // changed since last login, refresh last login timestamp
                    existing.setRoles(roles);
                    existing.setLastLoginAt(LocalDateTime.now());
                    log.info("Existing user updated on login: {}", email);
                    return userRepository.save(existing);
                })
                .orElseGet(() -> {
                    // First login — create a local record from assertion attributes
                    log.info("Creating new user from SAML assertion: {}", email);
                    return userRepository.save(
                            new AppUser(email, firstName, lastName, roles));
                });
    }

    private String mapGroupsToRoles(List<Object> groups) {
        if (groups == null || groups.isEmpty()) {
            return "ROLE_USER";
        }
        return groups.stream()
                .map(Object::toString)
                .map(group -> switch (group) {
                    case "Admin" -> "ROLE_ADMIN";
                    case "Manager" -> "ROLE_MANAGER";
                    default -> "ROLE_USER";
                })
                .distinct()
                .collect(Collectors.joining(","));
    }
}