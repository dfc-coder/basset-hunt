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
- Rules consulted: `1password-secret-key`, `1password-service-account-token`, `airtable-personnal-access-token`, `algolia-api-key`, `alibaba-access-key-id`, `anthropic-admin-api-key`, `anthropic-api-key`, `atlassian-api-token`, `aws-access-token`, `cloudflare-api-key`, `cohere-api-token`, `databricks-api-token`, `digitalocean-access-token`, `digitalocean-pat`, `digitalocean-refresh-token`, `doppler-api-token`, `flyio-access-token`, `gcp-api-key`, `github-app-token`, `github-fine-grained-pat`, `github-oauth`, `github-pat`, `github-refresh-token`, `gitlab-deploy-token`, `gitlab-oauth-app-secret`, `gitlab-pat`, `gitlab-pat-routable`, `gitlab-runner-authentication-token`, `grafana-service-account-token`, `heroku-api-key-v2`, `huggingface-access-token`, `jfrog-api-key`, `jfrog-identity-token`, `jwt`, `linear-api-key`, `mailgun-private-api-token`, `new-relic-user-api-key`, `notion-api-token`, `npm-access-token`, `okta-access-token`, `openai-api-key`, `perplexity-api-key`, `planetscale-api-token`, `planetscale-oauth-token`, `postman-api-token`, `private-key`, `pypi-upload-token`, `rubygems-api-token`, `sendgrid-api-token`, `sendinblue-api-token`, `sentry-org-token`, `sentry-user-token`, `shopify-access-token`, `shopify-custom-access-token`, `shopify-private-app-access-token`, `slack-bot-token`, `square-access-token`, `stripe-access-token`, `telegram-bot-api-token`

> Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated
> documentation files (the "Software"), to deal in the Software without restriction, including without
> limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the
> Software, and to permit persons to whom the Software is furnished to do so, subject to the following
> conditions: The above copyright notice and this permission notice shall be included in all copies or
> substantial portions of the Software. THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND.

## Kingfisher

- Project: https://github.com/mongodb/kingfisher
- License: Apache License 2.0, https://www.apache.org/licenses/LICENSE-2.0
- Rules consulted: `kingfisher.1password.1`, `kingfisher.1password.2`, `kingfisher.airtable.1`, `kingfisher.algolia.1`, `kingfisher.anthropic.1`, `kingfisher.anthropic.2`, `kingfisher.atlassian.3`, `kingfisher.auth.1`, `kingfisher.azure.1`, `kingfisher.azurestorage.2`, `kingfisher.brevo.1`, `kingfisher.buildkite.1`, `kingfisher.checkout.1`, `kingfisher.circleci.1`, `kingfisher.cloudflare.3`, `kingfisher.codecov.1`, `kingfisher.cohere.1`, `kingfisher.confluent.3`, `kingfisher.cratesio.1`, `kingfisher.databricks.1`, `kingfisher.datadog.2`, `kingfisher.datadog.3`, `kingfisher.deepseek.1`, `kingfisher.discord.2`, `kingfisher.dockerhub.1`, `kingfisher.dockerhub.3`, `kingfisher.doppler.3`, `kingfisher.firebase.1`, `kingfisher.firebase.2`, `kingfisher.flyio.1`, `kingfisher.github.1`, `kingfisher.github.5`, `kingfisher.github.6`, `kingfisher.gitlab.1`, `kingfisher.groq.1`, `kingfisher.heroku.2`, `kingfisher.hetzner.1`, `kingfisher.http.1`, `kingfisher.huggingface.1`, `kingfisher.launchdarkly.1`, `kingfisher.linear.1`, `kingfisher.linode.1`, `kingfisher.mailchimp.1`, `kingfisher.mailgun.2`, `kingfisher.mercadopago.1`, `kingfisher.mistral.1`, `kingfisher.mixpanel.1`, `kingfisher.mongodb.1`, `kingfisher.mongodb.4`, `kingfisher.mysql.1`, `kingfisher.netlify.3`, `kingfisher.netrc.1`, `kingfisher.newrelic.1`, `kingfisher.notion.1`, `kingfisher.npm.2`, `kingfisher.nuget.1`, `kingfisher.okta.1`, `kingfisher.openai.1`, `kingfisher.pagerduty.1`, `kingfisher.pinecone.1`, `kingfisher.plaid.4`, `kingfisher.plaid.5`, `kingfisher.postgres.1`, `kingfisher.postman.1`, `kingfisher.pypi.1`, `kingfisher.redis.1`, `kingfisher.replicate.1`, `kingfisher.rubygems.1`, `kingfisher.segment.1`, `kingfisher.sendgrid.1`, `kingfisher.slack.1`, `kingfisher.snyk.1`, `kingfisher.sonarqube.1`, `kingfisher.square.1`, `kingfisher.square.3`, `kingfisher.supabase.1`, `kingfisher.supabase.4`, `kingfisher.telegram.1`, `kingfisher.twilio.2`, `kingfisher.upstash.1`, `kingfisher.uri.1`, `kingfisher.vercel.2`, `kingfisher.vercel.3`, `kingfisher.xai.1`

## Secrets Patterns DB

- Project: https://github.com/mazen160/secrets-patterns-db, by Mazin Ahmed
- License: Creative Commons Attribution 4.0 International, https://creativecommons.org/licenses/by/4.0/.
  Its README states that the TruffleHog data in the database is licensed under the AGPL.
- Rules consulted: `spdb-alibaba-2`, `spdb-aws-1`, `spdb-aws-secret-access-key`, `spdb-aws-secret-key`, `spdb-bearer-token`, `spdb-checkout-1`, `spdb-codecov-token`, `spdb-digitaloceantoken`, `spdb-discordbottoken-1`, `spdb-github-2`, `spdb-google-api-key`, `spdb-launchdarkly`, `spdb-mailchimp-api-key`, `spdb-npm-token-1`, `spdb-pagerdutyapikey`, `spdb-slack`, `spdb-snykkey`, `spdb-square-oauth-secret`, `spdb-stripe-restricted-api-key`, `spdb-stripe-secret-key`, `spdb-twilio-token`, `spdb-uri`
