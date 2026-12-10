# Customer assets

Source layout: `assets/customer-branding/` and `assets/service-icons/`. These directories contain placeholders only. In a deployed installation ARC stores uploaded or URL-imported files under `/state/assets/customer-branding/` and `/state/assets/service-icons/` in the existing persistent settings volume. The read-only application image and Git history never contain customer uploads. Back up the entire `/state` volume.

PNG, JPEG, GIF and WebP, up to 2 MiB per file and 100 MiB per installation. SVG/HTML are rejected. Direct HTTPS URL imports require public destinations, validated TLS and no redirects. Files are copied locally; ARC does not hotlink customer artwork. Resetting branding keeps the original ARC/SysAdDad identity and removes the customer overlay.
