"""Large incremental real-data crawl (OSV -> GitHub).

Persists samples after EACH commit so progress survives rate-limit stalls.
Set VULNGUARD_GITHUB_TOKEN to raise the GitHub limit from 60/hr to 5000/hr.

    python -m vulnguard.scripts.crawl [--limit-per-pkg N] [--max-commits N]
"""
from __future__ import annotations

import argparse

from ..db import init_db
from ..ingestion.osv_collector import OSVCollector
from ..ingestion.github_collector import GitHubCollector
from ..ingestion.persist import upsert_samples, dataset_stats

# Broad set of packages known to carry many CVE-linked fix commits.
PYPI = [
    "Django", "Flask", "PyYAML", "Jinja2", "numpy", "Pillow", "requests",
    "urllib3", "cryptography", "lxml", "Werkzeug", "aiohttp", "tornado",
    "paramiko", "scrapy", "celery", "redis", "SQLAlchemy", "Twisted",
    "ansible", "notebook", "matplotlib", "pandas", "transformers", "gradio",
    "mlflow", "sanic", "bottle", "httpx", "PyJWT", "oauthlib", "Markdown",
    "bleach", "defusedxml", "reportlab", "rencode", "waitress", "salt",
    "plone", "cairosvg", "wagtail", "sqlparse", "pymongo", "flask-cors",
    "python-jose", "authlib", "starlette", "fastapi", "pydantic",
]
MAVEN = [
    "com.fasterxml.jackson.core:jackson-databind",
    "org.apache.tomcat:tomcat-catalina", "org.springframework:spring-web",
    "org.springframework:spring-core", "org.apache.logging.log4j:log4j-core",
    "com.google.guava:guava", "org.apache.commons:commons-compress",
    "org.apache.struts:struts2-core", "org.hibernate:hibernate-core",
    "org.eclipse.jetty:jetty-server", "org.apache.httpcomponents:httpclient",
    "org.yaml:snakeyaml", "org.apache.cxf:cxf-core", "org.keycloak:keycloak-core",
    "org.apache.shiro:shiro-core", "org.jenkins-ci.main:jenkins-core",
    "org.springframework.security:spring-security-core",
    "com.h2database:h2", "org.apache.activemq:activemq-broker",
    "net.sf.jasperreports:jasperreports",
]
PACKAGES = [(n, "PyPI") for n in PYPI] + [(n, "Maven") for n in MAVEN]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--limit-per-pkg", type=int, default=30)
    ap.add_argument("--max-commits", type=int, default=600)
    args = ap.parse_args()

    init_db()
    osv, gh = OSVCollector(), GitHubCollector()
    print(f"[crawl] discovering fix commits across {len(PACKAGES)} packages...")
    pairs = list(osv.iter_fix_commits(PACKAGES, limit_per_pkg=args.limit_per_pkg))
    # de-dup commit urls
    seen, uniq = set(), []
    for url, meta in pairs:
        key = url.split("#")[0]
        if key not in seen:
            seen.add(key)
            uniq.append((url, meta))
    uniq = uniq[: args.max_commits]
    print(f"[crawl] {len(uniq)} unique commits to fetch")

    total = 0
    for i, (url, meta) in enumerate(uniq, 1):
        try:
            samples = gh.collect_commit(url, cve_id=meta.get("cve_id"),
                                        cwe_id=meta.get("cwe_id"))
        except Exception as e:
            print(f"[crawl] {i}/{len(uniq)} error: {e}")
            continue
        if samples:
            n = upsert_samples(samples)
            total += n
            if n:
                print(f"[crawl] {i}/{len(uniq)} +{n} (new total {total}) {meta.get('cve_id')}")
    print(f"[crawl] DONE inserted {total} new samples")
    print(f"[crawl] stats: {dataset_stats()}")


if __name__ == "__main__":
    main()
