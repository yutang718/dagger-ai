# Dagger-AI tool-runner — best-of-breed pentest tools on Kali. Lab/authorized use only.
#
# Multi-stage build: the ProjectDiscovery / Go tools are COMPILED in a throwaway
# builder stage, and the final image keeps only the compiled binaries plus the
# nuclei templates. The Go toolchain and its multi-GB build/module cache — which
# previously ballooned the image to ~16 GB — never reach the runtime image.

# ---------------------------------------------------------------- stage 1: build
# Compile the Go tools here. Everything in this stage (golang-go, the module
# cache under /root/go/pkg, the build cache) is discarded; only /stage survives.
FROM kalilinux/kali-rolling AS gobuild

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/root/go/bin:${PATH}"

# `libpcap-dev` + `gcc` are build-time deps for naabu: it is a CGO tool that
# links libpcap, so `go install naabu` needs the pcap headers and a C compiler
# to compile and link. (The runtime stage only needs the `libpcap0.8` lib.)
RUN apt-get update && apt-get install -y --no-install-recommends \
        golang-go gcc libpcap-dev git ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*

# ProjectDiscovery httpx/nuclei/subfinder/dnsx/katana/naabu/tlsx, dalfox, gau,
# and the secret scanners gitleaks/trufflehog, via go install. Independently
# with retries so a transient network blip on one does not skip the rest.
RUN for pkg in \
        github.com/projectdiscovery/httpx/cmd/httpx@latest \
        github.com/projectdiscovery/nuclei/v3/cmd/nuclei@latest \
        github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest \
        github.com/projectdiscovery/dnsx/cmd/dnsx@latest \
        github.com/projectdiscovery/katana/cmd/katana@latest \
        github.com/projectdiscovery/naabu/v2/cmd/naabu@latest \
        github.com/projectdiscovery/tlsx/cmd/tlsx@latest \
        github.com/hahwul/dalfox/v2@latest \
        github.com/lc/gau/v2/cmd/gau@latest \
        github.com/gitleaks/gitleaks/v8@latest \
        github.com/trufflesecurity/trufflehog/v3@latest ; do \
        (go install "$pkg" || go install "$pkg" || go install "$pkg") \
            || echo "WARN: could not install $pkg" ; \
    done

# Bake the nuclei templates via a shallow git clone into nuclei's default
# templates dir (~/nuclei-templates for this nuclei version). We deliberately do
# NOT use `nuclei -update-templates`: its HTTP client times out while reading the
# large release-zip body on slow/CI networks ("context deadline exceeded ...
# reading body") and then silently leaves an EMPTY templates dir. A git clone is
# reliable and resumable. The shallow .git is kept (small) so the runner can
# `git pull` to refresh templates at runtime without a rebuild.
RUN git clone --depth 1 https://github.com/projectdiscovery/nuclei-templates.git \
        /root/nuclei-templates \
        || echo "WARN: nuclei-templates clone failed" ; \
    mkdir -p /stage/bin /stage/home ; \
    cp -a /root/go/bin/. /stage/bin/ 2>/dev/null || true ; \
    (cp -a /root/nuclei-templates /stage/home/nuclei-templates 2>/dev/null || true)

# ---------------------------------------------------------------- stage 2: runtime
FROM kalilinux/kali-rolling

ENV DEBIAN_FRONTEND=noninteractive \
    PATH="/usr/local/bin:${PATH}" \
    PYTHONUNBUFFERED=1

# Runtime pentest tools from Kali repos — NO Go toolchain. `libpcap0.8` is the
# runtime library naabu needs (not the -dev headers). The small runner API
# (FastAPI + uvicorn + pydantic) is installed from Kali's own apt packages,
# which match the base image's Python and avoid compiling pydantic-core from
# Rust source (Kali's Python has no prebuilt wheel for it).
# The slimming (seclists + doc/locale) MUST run in the SAME layer as the apt
# install: a `rm` in a later layer only adds a whiteout and does not reclaim the
# bytes the install layer already wrote, so it would not shrink the image.
# seclists ships ~1.9GB of wordlists but the ffuf wrapper only needs
# Discovery/Web-Content (its default common.txt lives there) — keep that one dir
# and drop the rest. docs/locale have no runtime use. A caller wanting another
# wordlist passes it via the `wordlist` option.
RUN apt-get update && apt-get install -y --no-install-recommends \
        nmap sqlmap whatweb ffuf seclists dnsutils theharvester \
        wafw00f commix arjun testssl.sh wpscan zaproxy \
        hydra exploitdb libpcap0.8 \
        git ca-certificates curl python3-pip \
        python3 python3-fastapi python3-uvicorn python3-pydantic \
    && find /usr/share/seclists -mindepth 1 -maxdepth 1 ! -name Discovery \
        -exec rm -rf {} + \
    && find /usr/share/seclists/Discovery -mindepth 1 -maxdepth 1 ! -name Web-Content \
        -exec rm -rf {} + \
    && rm -rf /usr/share/doc/* /usr/share/locale/* /var/lib/apt/lists/*

# git-dumper recovers an exposed .git directory (pure-python; tolerate failure).
RUN pip3 install --no-cache-dir --break-system-packages git-dumper \
    || echo "WARN: git-dumper not installed"

# Web-deepening tools: XSStrike (context/WAF-aware XSS) and SSTImap (server-side
# template injection). Prefer Kali's apt packages; fall back to an upstream git
# clone + a /usr/local/bin launcher so a package rename never breaks the build.
RUN apt-get update \
    && (apt-get install -y --no-install-recommends xsstrike \
        || (git clone --depth 1 https://github.com/s0md3v/XSStrike /opt/xsstrike \
            && pip3 install --no-cache-dir --break-system-packages -r /opt/xsstrike/requirements.txt \
            && printf '#!/bin/sh\nexec python3 /opt/xsstrike/xsstrike.py "$@"\n' > /usr/local/bin/xsstrike \
            && chmod +x /usr/local/bin/xsstrike) \
        || echo "WARN: xsstrike not installed") \
    && (apt-get install -y --no-install-recommends sstimap \
        || (git clone --depth 1 https://github.com/vladko312/SSTImap /opt/sstimap \
            && pip3 install --no-cache-dir --break-system-packages -r /opt/sstimap/requirements.txt \
            && printf '#!/bin/sh\nexec python3 /opt/sstimap/sstimap.py "$@"\n' > /usr/local/bin/sstimap \
            && chmod +x /usr/local/bin/sstimap) \
        || echo "WARN: sstimap not installed") \
    && rm -rf /var/lib/apt/lists/*

# Trivy: container image / repo / IaC / SBOM(SCA) scanning (supply-chain module).
# Installed from Aqua's official release script; the vulnerability DB is fetched
# and cached on first scan at runtime.
RUN curl -sfL https://raw.githubusercontent.com/aquasecurity/trivy/main/contrib/install.sh \
        | sh -s -- -b /usr/local/bin \
    || echo "WARN: trivy not installed"

# Compiled Go tools (onto PATH) + nuclei templates, from the builder stage —
# without any of the Go build/module cache that produced them.
COPY --from=gobuild /stage/bin/ /usr/local/bin/
COPY --from=gobuild /stage/home/ /root/

WORKDIR /srv
COPY tools.py runner.py ./

EXPOSE 9020
# Launch via `python3 -m uvicorn` — Kali's apt uvicorn package doesn't put a
# `uvicorn` console script on PATH, but the module is importable.
CMD ["python3", "-m", "uvicorn", "runner:app", "--host", "0.0.0.0", "--port", "9020"]
