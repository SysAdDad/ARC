# ARC 1.18.2 Beta 1

The guided workflow is now the default, with Advanced view available as a toggle. Public services can enroll in DDNS automatically when the administrator preference is enabled. The wizard stages protected NPM routes before publishing DNS and verifies configured admin-path blocks before applying changes. Administrator password confirmation remains enabled.

DDNS enrollment now confirms the actual updater result, reports token failures clearly, and waits for restart completion when removing tracking. The Use DDNS address button preserves the tracking choice.

Validation: automated provider, onboarding, workflow, HTTP and safety checks passed. A disposable live test confirmed public DNS, two Pi-hole resolvers, DDNS enrollment, HTTPS access and blocked admin paths, followed by complete cleanup. AdGuard Home, Caddy and deSEC remain experimental and have not been validated against live services.
