# BERNDROID — WORKING CONTEXT

## 1. PROJECT IDENTITY

BernDroid is an independent project within the broader Bern technology ecosystem.

Its purpose is to create a comprehensive Linux-based Android device management, diagnostics, maintenance, recovery, automation, development, and security research platform.

BernDroid must be useful as a standalone application while remaining compatible with the broader Bern ecosystem.

Primary development environment:

- Linux.

- MX Linux / Debian-based distributions.

- x86\_64 workstations.

- Raspberry Pi 4 (8 GB RAM) as a secondary portable and field platform.

Primary development workstation:

- Alienware Aurora R13.

- NVIDIA RTX 3080 Ti, 12 GB VRAM.

- Linux-based development environment.

The application must not require an NVIDIA GPU for its normal functionality.

## 2. DEVELOPMENT PHILOSOPHY

Development priorities:

1. Research and development first.

2. Practical functionality over decorative interfaces.

3. Modular architecture.

4. Independent operation of individual modules.

5. Compatibility with real Android devices.

6. Linux-first implementation.

7. Extensibility and maintainability.

8. Commercial potential without prematurely restricting R&D.

Do not unnecessarily limit development to features intended for immediate commercial release.

Do not reject useful software, tools, libraries, or dependencies simply because their licenses impose restrictions on redistribution or commercial use.

Instead:

- Evaluate useful tools.

- Install and test them when technically appropriate.

- Record their licenses and obligations.

- Distinguish personal use, laboratory use, development, commercial deployment, and redistribution.

- Maintain a licensing and compliance register.

- Never assume that installation or modification grants redistribution rights.

Create a separate licensing assessment before any commercial packaging or distribution.

## 3. WORKING RULES FOR CLAUDE CODE

Before making changes:

- Inspect the existing repository and project structure.

- Identify existing functionality and dependencies.

- Read existing documentation and configuration.

- Determine what is already implemented.

- Identify incomplete features and technical limitations.

- Understand the current architecture before proposing replacements.

Never assume that a feature is missing simply because it is not immediately visible.

Do not rebuild existing functionality unnecessarily.

Preserve working features and existing user data.

Prefer incremental improvements over unnecessary rewrites.

Before introducing a new dependency:

- Explain its purpose.

- Evaluate compatibility.

- Consider maintenance and security.

- Record licensing information.

Do not silently remove, replace, or disable existing functionality.

## 4. IMPLEMENTATION AND TESTING

Every meaningful implementation must include appropriate validation.

Requirements:

- Test actual functionality, not just interface appearance.

- Test device detection and disconnection.

- Test USB and supported wireless connections.

- Validate command execution and error handling.

- Test multiple-device scenarios where applicable.

- Verify that destructive operations require appropriate confirmation.

- Test compatibility with the supported Linux environment.

- Document known limitations.

Never report a feature as completed when it is only a placeholder, mockup, or untested implementation.

Clearly distinguish:

- Implemented.

- Partially implemented.

- Experimental.

- Planned.

- Unsupported.

## 5. ARCHITECTURE

Keep the application modular.

Separate:

- User interface.

- Device detection.

- ADB execution.

- Fastboot execution.

- Device diagnostics.

- Application management.

- Firmware management.

- Recovery operations.

- Security analysis.

- Automation.

- Reporting.

- Privileged access management.

- Audit logging.

Avoid coupling the user interface directly to low-level device operations.

Privileged permissions must be enforced in the execution layer, not just hidden or disabled in the interface.

Individual engines should be reusable by other Bern ecosystem applications when appropriate.

## 6. PRIVILEGED MODES

BernDroid must implement four operational levels:

- NORMAL

- ADVANCED

- GOD

- GOD + ULTRA

God Mode and God + Ultra must be protected by separate authentication mechanisms.

They exist for:

- Education.

- Research and development.

- Authorized security testing.

- Advanced diagnostics.

- Experimental operations.

- Exceptional troubleshooting.

- Recovery scenarios.

- Technical demonstrations.

- Testing Bern-developed applications and systems.

Do not artificially restrict legitimate technical capabilities simply because they are powerful.

However, privileged access must not be confused with permission to operate on devices or systems without authorization.

God + Ultra is intended for exceptional laboratory and development scenarios, including experimental and high-impact operations.

Privileged operations must have appropriate authorization checks, impact warnings, and audit records.

Never implement secret backdoors, credential theft, unauthorized surveillance, or mechanisms intended to defeat ownership protections.

## 7. SAFETY AND DEVICE INTEGRITY

Distinguish between:

- Device ownership.

- Explicit authorization.

- ADB debugging authorization.

- Bootloader permissions.

- Manufacturer restrictions.

- Hardware and firmware limitations.

Do not claim that BernDroid can override hardware, firmware, encryption, or manufacturer security restrictions merely because God Mode is activated.

Operations involving partitions, firmware, bootloader state, data erasure, or device security must be handled carefully.

Preserve evidence and user data whenever possible.

Clearly explain irreversible consequences before execution.

## 8. DOCUMENTATION

Maintain useful documentation throughout development.

Required documentation includes:

- README.

- Installation instructions.

- Architecture overview.

- Module documentation.

- Supported device and feature matrix.

- Dependency register.

- Licensing register.

- Security model.

- Privileged modes documentation.

- Known limitations.

- Testing procedures.

- Development roadmap.

Update documentation when functionality or architecture changes.

## 9. DEVELOPMENT APPROACH

Work incrementally.

For each development milestone:

1. Inspect.

2. Assess.

3. Propose.

4. Implement.

5. Test.

6. Document.

7. Report remaining limitations.

Do not rush into a complete implementation before validating the foundational architecture.

Prioritize a functional and reliable Linux application over an oversized collection of disconnected tools.

## 10. LONG-TERM OBJECTIVE

BernDroid should eventually become a comprehensive Android technical workstation.

It should support individual users, technicians, developers, repair professionals, educators, researchers, and authorized security specialists.

It must remain independently useful while supporting integration with:

- BernSpire.

- BernShield.

- Bern-AI-Lab.

- BernPi.

- Other future Bern ecosystem projects.

The ultimate goal is a modular, extensible, technically capable, and commercially viable platform.

