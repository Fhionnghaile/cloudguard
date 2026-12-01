from __future__ import annotations
import json
from ..model import Finding
from ._util import account_id

_BPA_KEYS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")


def _star_statements(pol: dict) -> list[dict]:
    out = []
    for st in pol.get("Statement", []):
        pr = st.get("Principal")
        if st.get("Effect") == "Allow" and (pr == "*" or pr == {"AWS": "*"}):
            out.append(st)
    return out


def _policy_is_public(s3, name: str, star: list[dict]) -> bool:
    """S3's own verdict first: a Principal:* grant narrowed by a condition (e.g. aws:PrincipalAccount,
    aws:SourceVpce) is not public, and S3 knows that better than any re-implementation.
    If the verdict is unavailable, fall back conservatively: public unless every wildcard grant is conditioned."""
    try:
        return bool(s3.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"])
    except Exception:
        return any(not st.get("Condition") for st in star)


def _scan(session):
    """Yields (bucket, reasons_public, wildcard_but_restricted) for buckets whose Block Public Access is not fully on."""
    s3 = session.client("s3")
    for b in s3.list_buckets().get("Buckets", []):
        name = b["Name"]
        try:
            cfg = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
        except Exception:
            cfg = {}
        if all(cfg.get(k, False) for k in _BPA_KEYS):
            continue
        reasons, restricted = [], False
        try:
            for g in s3.get_bucket_acl(Bucket=name).get("Grants", []):
                uri = g.get("Grantee", {}).get("URI", "")
                if uri.endswith("AllUsers") or uri.endswith("AuthenticatedUsers"):
                    reasons.append("acl:public-grant")
        except Exception:
            pass
        try:
            pol = json.loads(s3.get_bucket_policy(Bucket=name)["Policy"])
        except Exception:
            pol = None
        if pol:
            star = _star_statements(pol)
            if star:
                if _policy_is_public(s3, name, star):
                    reasons.append("policy:principal-star")
                else:
                    restricted = True
        yield name, sorted(set(reasons)), restricted


class S3Public:
    """Critical: a bucket that is actually public (public ACL grant, or a policy S3 itself rates public)."""
    id = "s3-public"; severity = "critical"
    def run(self, session) -> list[Finding]:
        acct = account_id(session)
        return [Finding(self.id, self.severity, f"arn:aws:s3:::{n}", acct, "global", {"reasons": r})
                for n, r, _ in _scan(session) if r]


class S3WildcardPolicy:
    """Medium: Block Public Access is off and the policy grants Principal:* but conditions keep it non-public today.
    Not exposed now, but one edited condition away from public: worth knowing, not worth a critical alert."""
    id = "s3-wildcard-policy"; severity = "medium"
    def run(self, session) -> list[Finding]:
        acct = account_id(session)
        return [Finding(self.id, self.severity, f"arn:aws:s3:::{n}", acct, "global",
                        {"reasons": ["policy:principal-star-restricted", "bpa:off"]})
                for n, r, restricted in _scan(session) if restricted and not r]
