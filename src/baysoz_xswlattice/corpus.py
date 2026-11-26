"""Embedded adversarial corpus — Baysöz Labs <baysozlabs@proton.me>."""

from __future__ import annotations

from dataclasses import dataclass

from .forge import VARIANT_SPECS, make_variant

BENIGN_SIGNED_RESPONSE = """<?xml version="1.0" encoding="UTF-8"?>
<!-- Baysöz Labs <baysozlabs@proton.me> — fixture material, not a trusted credential -->
<samlp:Response xmlns:samlp="urn:oasis:names:tc:SAML:2.0:protocol"
                xmlns:saml="urn:oasis:names:tc:SAML:2.0:assertion"
                xmlns:ds="http://www.w3.org/2000/09/xmldsig#"
                ID="resp-1" Version="2.0" IssueInstant="2026-11-26T00:00:00Z">
  <saml:Issuer>https://idp.example.test</saml:Issuer>
  <ds:Signature Id="sig-1">
    <ds:SignedInfo>
      <ds:CanonicalizationMethod Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
      <ds:SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"/>
      <ds:Reference URI="#a-1">
        <ds:Transforms>
          <ds:Transform Algorithm="http://www.w3.org/2000/09/xmldsig#enveloped-signature"/>
          <ds:Transform Algorithm="http://www.w3.org/2001/10/xml-exc-c14n#"/>
        </ds:Transforms>
        <ds:DigestMethod Algorithm="http://www.w3.org/2001/04/xmlenc#sha256"/>
        <ds:DigestValue>kbidID0aoMJHE/xP8T+vRwW9b8cmCV6xUww3FX1rXkA=</ds:DigestValue>
      </ds:Reference>
    </ds:SignedInfo>
    <ds:SignatureValue>Y9C632L4MmtpJp610SZYz0VS1CNffyai+PJdQGr09ZA6NydLLozcVtmfdbQBSTSMjXPd/E6Kt191WUYmjy7I8Q==</ds:SignatureValue>
    <ds:KeyInfo>
      <ds:X509Data>
        <ds:X509Certificate>dy4ibqSCOLQNi44hggVeDr5J1QLev+KvR9JworloQBA=</ds:X509Certificate>
      </ds:X509Data>
    </ds:KeyInfo>
  </ds:Signature>
  <saml:Assertion ID="a-1" Version="2.0" IssueInstant="2026-11-26T00:00:00Z">
    <saml:Issuer>https://idp.example.test</saml:Issuer>
    <saml:Subject>
      <saml:NameID
        Format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress">alice@example.test</saml:NameID>
      <saml:SubjectConfirmation Method="urn:oasis:names:tc:SAML:2.0:cm:bearer">
        <saml:SubjectConfirmationData InResponseTo="req-1" Recipient="https://sp.example.test/acs"/>
      </saml:SubjectConfirmation>
    </saml:Subject>
    <saml:Conditions NotBefore="2026-11-26T00:00:00Z" NotOnOrAfter="2026-11-26T01:00:00Z">
      <saml:AudienceRestriction>
        <saml:Audience>https://sp.example.test</saml:Audience>
      </saml:AudienceRestriction>
    </saml:Conditions>
    <saml:AuthnStatement AuthnInstant="2026-11-26T00:00:00Z">
      <saml:AuthnContext>
        <saml:AuthnContextClassRef>urn:oasis:names:tc:SAML:2.0:ac:classes:PasswordProtectedTransport</saml:AuthnContextClassRef>
      </saml:AuthnContext>
    </saml:AuthnStatement>
    <saml:AttributeStatement>
      <saml:Attribute Name="role">
        <saml:AttributeValue>viewer</saml:AttributeValue>
      </saml:Attribute>
    </saml:AttributeStatement>
  </saml:Assertion>
</samlp:Response>
"""


@dataclass(frozen=True)
class CorpusCase:
    """One named XML input with its expected deterministic rule set."""

    name: str
    description: str
    xml: bytes
    expected_rules: tuple[str, ...]


def corpus_cases() -> tuple[CorpusCase, ...]:
    """Return the benign baseline plus every key-free adversarial variant."""
    source_text = BENIGN_SIGNED_RESPONSE
    cases = [
        CorpusCase(
            "benign-baseline",
            "Well-formed single-signature SAML response with one signed assertion",
            source_text.encode("utf-8"),
            (),
        )
    ]
    for name, description, expected in VARIANT_SPECS:
        cases.append(CorpusCase(name, description, make_variant(name, source_text), expected))
    return tuple(cases)
