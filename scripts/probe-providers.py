#!/usr/bin/env python3
"""Send one made-up credential per provider through `basset --verify` and check how each rejects it.

Run it by hand (it contacts the real providers; it is not a CI job):

    python3 scripts/probe-providers.py target/release/basset

Every value is generated at run time and belongs to nobody. A rejection proves the endpoint exists and
that its answer is read as `inactive`; it does not prove that a real credential is recognised as
`active`, which only a real credential can show.
"""
import json
import random
import string
import subprocess
import sys

ALNUM = string.ascii_letters + string.digits
LOWER = string.ascii_lowercase + string.digits
AWS_ID = string.ascii_uppercase + "234567"


def main() -> int:
    if len(sys.argv) != 2:
        sys.exit(f"usage: {sys.argv[0]} <path to basset>")
    binary = sys.argv[1]
    rng = random.Random()

    def token(length: int, alphabet: str = ALNUM) -> str:
        return "".join(rng.choice(alphabet) for _ in range(length))

    def digits() -> int:
        return rng.randint(10**11, 10**12 - 1)

    # provider -> (document, detector that routes to the verifier, status a made-up value must get)
    probes = {
        "github": (f"GITHUB_TOKEN=ghp_{token(36)}", "github.pat", "inactive"),
        "gitlab": (f"GITLAB_TOKEN=glpat-{token(20)}", "gitlab.access-token", "inactive"),
        "slack": (f"SLACK_BOT_TOKEN=xoxb-{digits()}-{digits()}-{token(24)}", "slack.bot-user-token", "inactive"),
        "stripe": (f"STRIPE_KEY=sk_live_{token(24)}", "stripe.secret-key", "inactive"),
        "openai": (f"OPENAI_API_KEY=sk-proj-{token(44)}T3BlbkFJ{token(44)}", "openai.api-key", "inactive"),
        "anthropic": (f"ANTHROPIC_API_KEY=sk-ant-api03-{token(93, ALNUM + '-_')}AA", "anthropic.api-key", "inactive"),
        "google": (f"GEMINI_API_KEY=AIza{token(35, ALNUM + '-_')}", "google.api-key", "inactive"),
        "npm": (f"NPM_TOKEN=npm_{token(36)}", "npm.access-token", "inactive"),
        # Azure cannot call a made-up PAT inactive (a 401 may be a valid token without profile scope).
        "azure": (f"AZURE_DEVOPS_PAT={token(76, LOWER)}AZDO{token(4, LOWER)}", "kingfisher.azure.devops.2", "error"),
        "aws": (
            f"aws_access_key_id=AKIA{token(16, AWS_ID)}\naws_secret_access_key={token(40, ALNUM + '+/')}",
            "aws.access-key-id",
            "inactive",
        ),
    }
    failures = 0
    for provider, (document, detector, expected) in probes.items():
        run = subprocess.run([binary, "stdin", "--verify"], input=document + "\n",
                             capture_output=True, text=True, timeout=120)
        rows = [json.loads(line) for line in run.stdout.splitlines() if '"detector"' in line]
        got = next(((row.get("verification") or {}).get("status") for row in rows if row["detector"] == detector), "no finding")
        verdict = "ok  " if got == expected else "FAIL"
        failures += got != expected
        print(f"{verdict} {provider:10} {detector:28} expected={expected:9} got={got}")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
