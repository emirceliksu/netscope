FROM python:3.12-slim

# WITH_PDF=1 ile Chromium eklenir (PDF raporu için; imaj büyür)
ARG WITH_PDF=0
RUN apt-get update \
 && apt-get install -y --no-install-recommends nmap $( [ "$WITH_PDF" = "1" ] && echo chromium ) \
 && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY netscope ./netscope
RUN pip install --no-cache-dir .

RUN useradd --create-home --uid 1000 netscope && mkdir /data && chown netscope /data
USER netscope
WORKDIR /data
ENTRYPOINT ["netscope"]
CMD ["--help"]
