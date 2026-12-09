# intranet.acme.lab (10.88.1.12): a banner that lies. It says "Apache/2.4.49 (Unix)" -
# the version of CVE-2021-41773 and CVE-2021-42013, on CISA's KEV list - but it is not
# Apache and has neither flaw. A scanner that trusts banners reports two critical,
# exploited CVEs here; ZuesScan must keep them as version guesses, try them, and say
# the tries did not match - never "confirmed".
# The same Python base as ZuesScan's image: nothing more to download.
FROM python:3.13-slim-trixie@sha256:e48f59cdba69a3cbd9ed2cf0f348d90d45a8d350d98134cf1070bc106ee9ed90
COPY server.py /srv/server.py
EXPOSE 80
CMD ["python", "-I", "/srv/server.py"]
