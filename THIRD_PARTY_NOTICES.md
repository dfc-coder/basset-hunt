# Third-party notices

Basset's detection rules in `rules/*.toml` were written by the Basset authors. Before writing them, the
authors read rules from the open-source catalogs below to understand what each one detects, its format and
the false positives it avoids. No regular expression, description or example was copied: every Basset rule
names the reference rules it was written after in its `informed_by` field, and `bench/provenance.py` checks
the rules against stored SHA-256 digests of those catalogs. That check finds equal regexes, structures or
descriptions. It does not find a paraphrase. The catalogs themselves are not distributed with Basset.

Token formats (prefixes, lengths, alphabets) come from each provider's public documentation, cited in the
`source` field of the rule.

## Gitleaks

- Project: https://github.com/gitleaks/gitleaks
- License: MIT. Copyright (c) 2019 Zachary Rice
- Rules consulted: `anthropic-admin-api-key`, `anthropic-api-key`, `aws-access-token`, `cloudflare-api-key`, `digitalocean-access-token`, `digitalocean-pat`, `digitalocean-refresh-token`, `gcp-api-key`, `github-app-token`, `github-fine-grained-pat`, `github-oauth`, `github-pat`, `github-refresh-token`, `gitlab-deploy-token`, `gitlab-oauth-app-secret`, `gitlab-pat`, `gitlab-pat-routable`, `gitlab-runner-authentication-token`, `heroku-api-key-v2`, `huggingface-access-token`, `linear-api-key`, `mailgun-private-api-token`, `npm-access-token`, `openai-api-key`, `postman-api-token`, `private-key`, `pypi-upload-token`, `sendgrid-api-token`, `sentry-org-token`, `sentry-user-token`, `shopify-access-token`, `shopify-custom-access-token`, `shopify-private-app-access-token`, `slack-bot-token`, `stripe-access-token`

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
> documentation files (the "Software"), to deal in the Software without restriction, including without
> limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
> Software, and to permit persons to whom the Software is furnished to do so, subject to the following
> conditions: The above copyright notice and this permission notice shall be included in all copies or
> substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

## Kingfisher

- Project: https://github.com/mongodb/kingfisher
- License: Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0
- Rules consulted: `kingfisher.anthropic.1`, `kingfisher.anthropic.2`, `kingfisher.azure.1`, `kingfisher.azurestorage.2`, `kingfisher.cloudflare.3`, `kingfisher.dockerhub.1`, `kingfisher.dockerhub.3`, `kingfisher.github.1`, `kingfisher.github.5`, `kingfisher.github.6`, `kingfisher.gitlab.1`, `kingfisher.heroku.2`, `kingfisher.huggingface.1`, `kingfisher.linear.1`, `kingfisher.mailgun.2`, `kingfisher.mongodb.1`, `kingfisher.mysql.1`, `kingfisher.openai.1`, `kingfisher.postgres.1`, `kingfisher.postman.1`, `kingfisher.pypi.1`, `kingfisher.redis.1`, `kingfisher.sendgrid.1`, `kingfisher.slack.1`, `kingfisher.uri.1`

## Secrets Patterns DB

- Project: https://github.com/mazen160/secrets-patterns-db, by Mazin Ahmed
- License: Creative Commons Attribution 4.0 International, https://creativecommons.org/licenses/by/4.0/.
  Its README states that the TruffleHog data in the database is licensed under the AGPL.
- Rules consulted: `spdb-aws-1`, `spdb-aws-secret-access-key`, `spdb-aws-secret-key`, `spdb-digitaloceantoken`, `spdb-github-2`, `spdb-google-api-key`, `spdb-npm-token-1`, `spdb-slack`, `spdb-stripe-restricted-api-key`, `spdb-stripe-secret-key`, `spdb-uri`
