FROM python:3.13-slim
RUN apt-get update && apt-get install -y --no-install-recommends openssh-client && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt
COPY oidc_auth.py auth-ui.js login_branding.py login.html provider-icons.json ./
COPY record_types.py dns_records.py dns-records.js monitoring.py dashboard.js service_workflow.py service-workflow.js app.py index.html cloudflare-zones.template.json providers.py provider-catalog.json provider-ui.js onboarding.py setup-wizard.js ./
RUN groupadd -g 65532 dns-editor \
    && useradd -u 65532 -g 65532 -M -d /state -s /usr/sbin/nologin dns-editor \
    && install -d -o 65532 -g 65532 /state
USER 65532:65532
EXPOSE 8090
CMD ["python", "app.py"]

