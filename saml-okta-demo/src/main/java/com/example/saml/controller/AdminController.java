package com.example.saml.controller;

import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;

@Controller
@RequestMapping("/admin")
public class AdminController {

    // @PreAuthorize evaluates the SpEL expression before the method runs.
    // If the current user doesn't have ROLE_ADMIN, Spring throws
    // AccessDeniedException → 403 response.
    // Works because @EnableGlobalMethodSecurity(prePostEnabled = true)
    // is on SecurityConfig.
    @PreAuthorize("hasRole('ADMIN')")
    @GetMapping("/dashboard")
    public String adminDashboard(Model model) {
        model.addAttribute("message", "Admin Dashboard — full access");
        return "admin";
    }

    @PreAuthorize("hasAnyRole('ADMIN', 'MANAGER')")
    @GetMapping("/reports")
    public String reports(Model model) {
        model.addAttribute("message", "Reports — admin and manager access");
        return "admin";
    }
}