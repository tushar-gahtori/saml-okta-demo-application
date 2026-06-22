package com.example.saml.service;

import com.example.saml.model.AppUser;
import com.example.saml.repository.UserRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.*;
import org.springframework.security.saml2.provider.service.authentication.Saml2AuthenticatedPrincipal;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.*;

class SamlUserServiceTest {

    @Mock
    private UserRepository userRepository;
    @Mock
    private Saml2AuthenticatedPrincipal principal;
    @InjectMocks
    private SamlUserService samlUserService;

    @BeforeEach
    void setUp() {
        MockitoAnnotations.openMocks(this);
    }

    private void mockPrincipal(String email, String fn, String ln,
            List<Object> groups) {
        when(principal.getFirstAttribute("email")).thenReturn(email);
        when(principal.getFirstAttribute("firstName")).thenReturn(fn);
        when(principal.getFirstAttribute("lastName")).thenReturn(ln);
        when(principal.getAttribute("groups")).thenReturn(groups);
    }

    @Test
    void firstLogin_createsNewUser() {
        mockPrincipal("alice@example.com", "Alice", "Smith", List.of("User"));
        when(userRepository.findByEmail("alice@example.com"))
                .thenReturn(Optional.empty());
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        AppUser result = samlUserService.resolveUser(principal);

        assertThat(result.getEmail()).isEqualTo("alice@example.com");
        assertThat(result.getFirstName()).isEqualTo("Alice");
        assertThat(result.getRoles()).isEqualTo("ROLE_USER");
        verify(userRepository, times(1)).save(any());
    }

    @Test
    void secondLogin_updatesRoles() {
        AppUser existing = new AppUser(
                "bob@example.com", "Bob", "Jones", "ROLE_USER");
        mockPrincipal("bob@example.com", "Bob", "Jones", List.of("Admin"));
        when(userRepository.findByEmail("bob@example.com"))
                .thenReturn(Optional.of(existing));
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        AppUser result = samlUserService.resolveUser(principal);

        assertThat(result.getRoles()).isEqualTo("ROLE_ADMIN");
    }

    @Test
    void adminGroup_mapsToRoleAdmin() {
        mockPrincipal("admin@example.com", "Admin", "User", List.of("Admin"));
        when(userRepository.findByEmail(any())).thenReturn(Optional.empty());
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        assertThat(samlUserService.resolveUser(principal).getRoles())
                .contains("ROLE_ADMIN");
    }

    @Test
    void noGroups_defaultsToRoleUser() {
        mockPrincipal("plain@example.com", "Plain", "User", null);
        when(userRepository.findByEmail(any())).thenReturn(Optional.empty());
        when(userRepository.save(any())).thenAnswer(i -> i.getArgument(0));

        assertThat(samlUserService.resolveUser(principal).getRoles())
                .isEqualTo("ROLE_USER");
    }
}