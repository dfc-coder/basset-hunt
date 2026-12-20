# Third-party notices

Basset's detection rules in `rules/*.toml` were written by the Basset authors. Before writing them, the
authors read rules from the open-source catalogs below to understand what each one detects, its format and
the false positives it avoids. Any overlap with a reference is recorded with a documented waiver: every Basset rule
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
- Additional rules consulted: `kingfisher.azure.devops.2`, `kingfisher.sonarcloud.1`.
- Rules consulted: `kingfisher.1password.1`, `kingfisher.1password.2`, `kingfisher.airtable.1`, `kingfisher.algolia.1`, `kingfisher.anthropic.1`, `kingfisher.anthropic.2`, `kingfisher.atlassian.3`, `kingfisher.auth.1`, `kingfisher.azure.1`, `kingfisher.azurestorage.2`, `kingfisher.brevo.1`, `kingfisher.buildkite.1`, `kingfisher.checkout.1`, `kingfisher.circleci.1`, `kingfisher.cloudflare.3`, `kingfisher.codecov.1`, `kingfisher.cohere.1`, `kingfisher.confluent.3`, `kingfisher.cratesio.1`, `kingfisher.databricks.1`, `kingfisher.datadog.2`, `kingfisher.datadog.3`, `kingfisher.deepseek.1`, `kingfisher.discord.2`, `kingfisher.dockerhub.1`, `kingfisher.dockerhub.3`, `kingfisher.doppler.3`, `kingfisher.firebase.1`, `kingfisher.firebase.2`, `kingfisher.flyio.1`, `kingfisher.github.1`, `kingfisher.github.5`, `kingfisher.github.6`, `kingfisher.gitlab.1`, `kingfisher.groq.1`, `kingfisher.heroku.2`, `kingfisher.hetzner.1`, `kingfisher.http.1`, `kingfisher.huggingface.1`, `kingfisher.launchdarkly.1`, `kingfisher.linear.1`, `kingfisher.linode.1`, `kingfisher.mailchimp.1`, `kingfisher.mailgun.2`, `kingfisher.mercadopago.1`, `kingfisher.mistral.1`, `kingfisher.mixpanel.1`, `kingfisher.mongodb.1`, `kingfisher.mongodb.4`, `kingfisher.mysql.1`, `kingfisher.netlify.3`, `kingfisher.netrc.1`, `kingfisher.newrelic.1`, `kingfisher.notion.1`, `kingfisher.npm.2`, `kingfisher.nuget.1`, `kingfisher.okta.1`, `kingfisher.openai.1`, `kingfisher.pagerduty.1`, `kingfisher.pinecone.1`, `kingfisher.plaid.4`, `kingfisher.plaid.5`, `kingfisher.postgres.1`, `kingfisher.postman.1`, `kingfisher.pypi.1`, `kingfisher.redis.1`, `kingfisher.replicate.1`, `kingfisher.rubygems.1`, `kingfisher.segment.1`, `kingfisher.sendgrid.1`, `kingfisher.slack.1`, `kingfisher.snyk.1`, `kingfisher.sonarqube.1`, `kingfisher.square.1`, `kingfisher.square.3`, `kingfisher.supabase.1`, `kingfisher.supabase.4`, `kingfisher.telegram.1`, `kingfisher.twilio.2`, `kingfisher.upstash.1`, `kingfisher.uri.1`, `kingfisher.vercel.2`, `kingfisher.vercel.3`, `kingfisher.xai.1`

## Secrets Patterns DB

- Project: https://github.com/mazen160/secrets-patterns-db, by Mazin Ahmed
- License: Creative Commons Attribution 4.0 International, https://creativecommons.org/licenses/by/4.0/.
  Its README states that the TruffleHog data in the database is licensed under the AGPL.
- Additional rules consulted: `spdb-docker-registry-auth`, `spdb-postmark`, `spdb-twine-password`.
- Rules consulted: `spdb-alibaba-2`, `spdb-aws-1`, `spdb-aws-secret-access-key`, `spdb-aws-secret-key`, `spdb-bearer-token`, `spdb-checkout-1`, `spdb-codecov-token`, `spdb-digitaloceantoken`, `spdb-discordbottoken-1`, `spdb-github-2`, `spdb-google-api-key`, `spdb-launchdarkly`, `spdb-mailchimp-api-key`, `spdb-npm-token-1`, `spdb-pagerdutyapikey`, `spdb-slack`, `spdb-snykkey`, `spdb-square-oauth-secret`, `spdb-stripe-restricted-api-key`, `spdb-stripe-secret-key`, `spdb-twilio-token`, `spdb-uri`

## Rust dependencies

<!-- Generated by scripts/rust-notices.py --write. -->

| Crate and version | Declared license | Selected license |
| --- | --- | --- |
| [adler2 2.0.1](https://crates.io/crates/adler2/2.0.1) | `0BSD OR MIT OR Apache-2.0` | `MIT` |
| [aho-corasick 1.1.5](https://crates.io/crates/aho-corasick/1.1.5) | `Unlicense OR MIT` | `MIT` |
| [anstream 1.0.0](https://crates.io/crates/anstream/1.0.0) | `MIT OR Apache-2.0` | `MIT` |
| [anstyle 1.0.14](https://crates.io/crates/anstyle/1.0.14) | `MIT OR Apache-2.0` | `MIT` |
| [anstyle-parse 1.0.0](https://crates.io/crates/anstyle-parse/1.0.0) | `MIT OR Apache-2.0` | `MIT` |
| [anstyle-query 1.1.5](https://crates.io/crates/anstyle-query/1.1.5) | `MIT OR Apache-2.0` | `MIT` |
| [anstyle-wincon 3.0.11](https://crates.io/crates/anstyle-wincon/3.0.11) | `MIT OR Apache-2.0` | `MIT` |
| [anyhow 1.0.105](https://crates.io/crates/anyhow/1.0.105) | `MIT OR Apache-2.0` | `MIT` |
| [base64 0.23.1](https://crates.io/crates/base64/0.23.1) | `MIT OR Apache-2.0` | `MIT` |
| [bitflags 2.13.2](https://crates.io/crates/bitflags/2.13.2) | `MIT OR Apache-2.0` | `MIT` |
| [block-buffer 0.10.4](https://crates.io/crates/block-buffer/0.10.4) | `MIT OR Apache-2.0` | `MIT` |
| [bumpalo 3.20.4](https://crates.io/crates/bumpalo/3.20.4) | `MIT OR Apache-2.0` | `MIT` |
| [bytes 1.12.2](https://crates.io/crates/bytes/1.12.2) | `MIT` | `MIT` |
| [cc 1.12.0](https://crates.io/crates/cc/1.12.0) | `MIT OR Apache-2.0` | `MIT` |
| [cfg-if 1.0.5](https://crates.io/crates/cfg-if/1.0.5) | `MIT OR Apache-2.0` | `MIT` |
| [cfg_aliases 0.2.2](https://crates.io/crates/cfg_aliases/0.2.2) | `MIT` | `MIT` |
| [clap 4.6.10](https://crates.io/crates/clap/4.6.10) | `MIT OR Apache-2.0` | `MIT` |
| [clap_builder 4.6.10](https://crates.io/crates/clap_builder/4.6.10) | `MIT OR Apache-2.0` | `MIT` |
| [clap_derive 4.6.9](https://crates.io/crates/clap_derive/4.6.9) | `MIT OR Apache-2.0` | `MIT` |
| [clap_lex 1.1.2](https://crates.io/crates/clap_lex/1.1.2) | `MIT OR Apache-2.0` | `MIT` |
| [colorchoice 1.0.5](https://crates.io/crates/colorchoice/1.0.5) | `MIT OR Apache-2.0` | `MIT` |
| [constant_time_eq 0.6.2](https://crates.io/crates/constant_time_eq/0.6.2) | `CC0-1.0 OR MIT-0 OR Apache-2.0` | `Apache-2.0` |
| [cpufeatures 0.2.17](https://crates.io/crates/cpufeatures/0.2.17) | `MIT OR Apache-2.0` | `MIT` |
| [crc32fast 1.5.6](https://crates.io/crates/crc32fast/1.5.6) | `MIT OR Apache-2.0` | `MIT` |
| [crossbeam-deque 0.8.8](https://crates.io/crates/crossbeam-deque/0.8.8) | `MIT OR Apache-2.0` | `MIT` |
| [crossbeam-epoch 0.9.21](https://crates.io/crates/crossbeam-epoch/0.9.21) | `MIT OR Apache-2.0` | `MIT` |
| [crossbeam-utils 0.8.23](https://crates.io/crates/crossbeam-utils/0.8.23) | `MIT OR Apache-2.0` | `MIT` |
| [crypto-common 0.1.7](https://crates.io/crates/crypto-common/0.1.7) | `MIT OR Apache-2.0` | `MIT` |
| [digest 0.10.7](https://crates.io/crates/digest/0.10.7) | `MIT OR Apache-2.0` | `MIT` |
| [either 1.19.0](https://crates.io/crates/either/1.19.0) | `MIT OR Apache-2.0` | `MIT` |
| [equivalent 1.0.3](https://crates.io/crates/equivalent/1.0.3) | `Apache-2.0 OR MIT` | `MIT` |
| [fallible-iterator 0.3.0](https://crates.io/crates/fallible-iterator/0.3.0) | `MIT/Apache-2.0` | `MIT` |
| [fallible-streaming-iterator 0.1.9](https://crates.io/crates/fallible-streaming-iterator/0.1.9) | `MIT/Apache-2.0` | `MIT` |
| [filetime 0.2.30](https://crates.io/crates/filetime/0.2.30) | `MIT/Apache-2.0` | `MIT` |
| [find-msvc-tools 0.1.16](https://crates.io/crates/find-msvc-tools/0.1.16) | `MIT OR Apache-2.0` | `MIT` |
| [flate2 1.1.11](https://crates.io/crates/flate2/1.1.11) | `MIT OR Apache-2.0` | `MIT` |
| [generic-array 0.14.7](https://crates.io/crates/generic-array/0.14.7) | `MIT` | `MIT` |
| [getrandom 0.2.17](https://crates.io/crates/getrandom/0.2.17) | `MIT OR Apache-2.0` | `MIT` |
| [getrandom 0.4.3](https://crates.io/crates/getrandom/0.4.3) | `MIT OR Apache-2.0` | `MIT` |
| [hashbrown 0.17.2](https://crates.io/crates/hashbrown/0.17.2) | `MIT OR Apache-2.0` | `MIT` |
| [heck 0.5.0](https://crates.io/crates/heck/0.5.0) | `MIT OR Apache-2.0` | `MIT` |
| [hex 0.4.3](https://crates.io/crates/hex/0.4.3) | `MIT OR Apache-2.0` | `MIT` |
| [hmac 0.12.1](https://crates.io/crates/hmac/0.12.1) | `MIT OR Apache-2.0` | `MIT` |
| [http 1.5.0](https://crates.io/crates/http/1.5.0) | `MIT OR Apache-2.0` | `MIT` |
| [httparse 1.10.1](https://crates.io/crates/httparse/1.10.1) | `MIT OR Apache-2.0` | `MIT` |
| [indexmap 2.14.2](https://crates.io/crates/indexmap/2.14.2) | `Apache-2.0 OR MIT` | `MIT` |
| [is_terminal_polyfill 1.70.2](https://crates.io/crates/is_terminal_polyfill/1.70.2) | `MIT OR Apache-2.0` | `MIT` |
| [itoa 1.0.19](https://crates.io/crates/itoa/1.0.19) | `MIT OR Apache-2.0` | `MIT` |
| [js-sys 0.3.107](https://crates.io/crates/js-sys/0.3.107) | `MIT OR Apache-2.0` | `MIT` |
| [libc 0.2.191](https://crates.io/crates/libc/0.2.191) | `MIT OR Apache-2.0` | `MIT` |
| [libsqlite3-sys 0.39.1](https://crates.io/crates/libsqlite3-sys/0.39.1) | `MIT` | `MIT` |
| [log 0.4.35](https://crates.io/crates/log/0.4.35) | `MIT OR Apache-2.0` | `MIT` |
| [memchr 2.8.3](https://crates.io/crates/memchr/2.8.3) | `Unlicense OR MIT` | `MIT` |
| [miniz_oxide 0.9.1](https://crates.io/crates/miniz_oxide/0.9.1) | `MIT OR Zlib OR Apache-2.0` | `MIT` |
| [nix 0.32.0](https://crates.io/crates/nix/0.32.0) | `MIT` | `MIT` |
| [once_cell 1.21.4](https://crates.io/crates/once_cell/1.21.4) | `MIT OR Apache-2.0` | `MIT` |
| [once_cell_polyfill 1.70.2](https://crates.io/crates/once_cell_polyfill/1.70.2) | `MIT OR Apache-2.0` | `MIT` |
| [percent-encoding 2.3.2](https://crates.io/crates/percent-encoding/2.3.2) | `MIT OR Apache-2.0` | `MIT` |
| [pkg-config 0.3.34](https://crates.io/crates/pkg-config/0.3.34) | `MIT OR Apache-2.0` | `MIT` |
| [proc-macro2 1.0.107](https://crates.io/crates/proc-macro2/1.0.107) | `MIT OR Apache-2.0` | `MIT` |
| [quote 1.0.47](https://crates.io/crates/quote/1.0.47) | `MIT OR Apache-2.0` | `MIT` |
| [r-efi 6.0.0](https://crates.io/crates/r-efi/6.0.0) | `MIT OR Apache-2.0 OR LGPL-2.1-or-later` | `MIT` |
| [rayon 1.12.0](https://crates.io/crates/rayon/1.12.0) | `MIT OR Apache-2.0` | `MIT` |
| [rayon-core 1.13.0](https://crates.io/crates/rayon-core/1.13.0) | `MIT OR Apache-2.0` | `MIT` |
| [regex 1.13.2](https://crates.io/crates/regex/1.13.2) | `MIT OR Apache-2.0` | `MIT` |
| [regex-automata 0.4.19](https://crates.io/crates/regex-automata/0.4.19) | `MIT OR Apache-2.0` | `MIT` |
| [regex-syntax 0.8.12](https://crates.io/crates/regex-syntax/0.8.12) | `MIT OR Apache-2.0` | `MIT` |
| [ring 0.17.14](https://crates.io/crates/ring/0.17.14) | `Apache-2.0 AND ISC` | `Apache-2.0 AND ISC` |
| [rusqlite 0.41.1](https://crates.io/crates/rusqlite/0.41.1) | `MIT` | `MIT` |
| [rustls 0.23.46](https://crates.io/crates/rustls/0.23.46) | `Apache-2.0 OR ISC OR MIT` | `MIT` |
| [rustls-pki-types 1.16.0](https://crates.io/crates/rustls-pki-types/1.16.0) | `MIT OR Apache-2.0` | `MIT` |
| [rustls-webpki 0.103.17](https://crates.io/crates/rustls-webpki/0.103.17) | `ISC` | `ISC` |
| [rustversion 1.0.23](https://crates.io/crates/rustversion/1.0.23) | `MIT OR Apache-2.0` | `MIT` |
| [same-file 1.0.6](https://crates.io/crates/same-file/1.0.6) | `Unlicense/MIT` | `MIT` |
| [serde 1.0.229](https://crates.io/crates/serde/1.0.229) | `MIT OR Apache-2.0` | `MIT` |
| [serde_core 1.0.229](https://crates.io/crates/serde_core/1.0.229) | `MIT OR Apache-2.0` | `MIT` |
| [serde_derive 1.0.229](https://crates.io/crates/serde_derive/1.0.229) | `MIT OR Apache-2.0` | `MIT` |
| [serde_json 1.0.154](https://crates.io/crates/serde_json/1.0.154) | `MIT OR Apache-2.0` | `MIT` |
| [serde_spanned 0.6.9](https://crates.io/crates/serde_spanned/0.6.9) | `MIT OR Apache-2.0` | `MIT` |
| [sha2 0.10.9](https://crates.io/crates/sha2/0.10.9) | `MIT OR Apache-2.0` | `MIT` |
| [shlex 2.0.1](https://crates.io/crates/shlex/2.0.1) | `MIT OR Apache-2.0` | `MIT` |
| [simd-adler32 0.3.10](https://crates.io/crates/simd-adler32/0.3.10) | `MIT` | `MIT` |
| [smallvec 1.16.6](https://crates.io/crates/smallvec/1.16.6) | `MIT OR Apache-2.0` | `MIT` |
| [strsim 0.11.1](https://crates.io/crates/strsim/0.11.1) | `MIT` | `MIT` |
| [subtle 2.6.1](https://crates.io/crates/subtle/2.6.1) | `BSD-3-Clause` | `BSD-3-Clause` |
| [syn 2.0.119](https://crates.io/crates/syn/2.0.119) | `MIT OR Apache-2.0` | `MIT` |
| [syn 3.0.10](https://crates.io/crates/syn/3.0.10) | `MIT OR Apache-2.0` | `MIT` |
| [tar 0.4.46](https://crates.io/crates/tar/0.4.46) | `MIT OR Apache-2.0` | `MIT` |
| [toml 0.8.23](https://crates.io/crates/toml/0.8.23) | `MIT OR Apache-2.0` | `MIT` |
| [toml_datetime 0.6.11](https://crates.io/crates/toml_datetime/0.6.11) | `MIT OR Apache-2.0` | `MIT` |
| [toml_edit 0.22.27](https://crates.io/crates/toml_edit/0.22.27) | `MIT OR Apache-2.0` | `MIT` |
| [toml_write 0.1.2](https://crates.io/crates/toml_write/0.1.2) | `MIT OR Apache-2.0` | `MIT` |
| [typed-path 0.13.0](https://crates.io/crates/typed-path/0.13.0) | `MIT OR Apache-2.0` | `MIT` |
| [typenum 1.20.1](https://crates.io/crates/typenum/1.20.1) | `MIT OR Apache-2.0` | `MIT` |
| [unicode-ident 1.0.27](https://crates.io/crates/unicode-ident/1.0.27) | `(MIT OR Apache-2.0) AND Unicode-3.0` | `MIT AND Unicode-3.0` |
| [untrusted 0.9.0](https://crates.io/crates/untrusted/0.9.0) | `ISC` | `ISC` |
| [ureq 3.5.2](https://crates.io/crates/ureq/3.5.2) | `MIT OR Apache-2.0` | `MIT` |
| [ureq-proto 0.7.1](https://crates.io/crates/ureq-proto/0.7.1) | `MIT OR Apache-2.0` | `MIT` |
| [utf8-zero 0.8.1](https://crates.io/crates/utf8-zero/0.8.1) | `MIT OR Apache-2.0` | `MIT` |
| [utf8parse 0.2.2](https://crates.io/crates/utf8parse/0.2.2) | `Apache-2.0 OR MIT` | `MIT` |
| [vcpkg 0.2.15](https://crates.io/crates/vcpkg/0.2.15) | `MIT/Apache-2.0` | `MIT` |
| [version_check 0.9.5](https://crates.io/crates/version_check/0.9.5) | `MIT/Apache-2.0` | `MIT` |
| [walkdir 2.5.1](https://crates.io/crates/walkdir/2.5.1) | `Unlicense/MIT` | `MIT` |
| [wasi 0.11.1+wasi-snapshot-preview1](https://crates.io/crates/wasi/0.11.1+wasi-snapshot-preview1) | `Apache-2.0 WITH LLVM-exception OR Apache-2.0 OR MIT` | `MIT` |
| [wasm-bindgen 0.2.130](https://crates.io/crates/wasm-bindgen/0.2.130) | `MIT OR Apache-2.0` | `MIT` |
| [wasm-bindgen-macro 0.2.130](https://crates.io/crates/wasm-bindgen-macro/0.2.130) | `MIT OR Apache-2.0` | `MIT` |
| [wasm-bindgen-macro-support 0.2.130](https://crates.io/crates/wasm-bindgen-macro-support/0.2.130) | `MIT OR Apache-2.0` | `MIT` |
| [wasm-bindgen-shared 0.2.130](https://crates.io/crates/wasm-bindgen-shared/0.2.130) | `MIT OR Apache-2.0` | `MIT` |
| [webpki-roots 1.0.12](https://crates.io/crates/webpki-roots/1.0.12) | `CDLA-Permissive-2.0` | `CDLA-Permissive-2.0` |
| [winapi-util 0.1.11](https://crates.io/crates/winapi-util/0.1.11) | `Unlicense OR MIT` | `MIT` |
| [windows-link 0.2.1](https://crates.io/crates/windows-link/0.2.1) | `MIT OR Apache-2.0` | `MIT` |
| [windows-sys 0.52.0](https://crates.io/crates/windows-sys/0.52.0) | `MIT OR Apache-2.0` | `MIT` |
| [windows-sys 0.61.2](https://crates.io/crates/windows-sys/0.61.2) | `MIT OR Apache-2.0` | `MIT` |
| [windows-targets 0.52.6](https://crates.io/crates/windows-targets/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_aarch64_gnullvm 0.52.6](https://crates.io/crates/windows_aarch64_gnullvm/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_aarch64_msvc 0.52.6](https://crates.io/crates/windows_aarch64_msvc/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_i686_gnu 0.52.6](https://crates.io/crates/windows_i686_gnu/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_i686_gnullvm 0.52.6](https://crates.io/crates/windows_i686_gnullvm/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_i686_msvc 0.52.6](https://crates.io/crates/windows_i686_msvc/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_x86_64_gnu 0.52.6](https://crates.io/crates/windows_x86_64_gnu/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_x86_64_gnullvm 0.52.6](https://crates.io/crates/windows_x86_64_gnullvm/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [windows_x86_64_msvc 0.52.6](https://crates.io/crates/windows_x86_64_msvc/0.52.6) | `MIT OR Apache-2.0` | `MIT` |
| [winnow 0.7.15](https://crates.io/crates/winnow/0.7.15) | `MIT` | `MIT` |
| [zeroize 1.9.2](https://crates.io/crates/zeroize/1.9.2) | `Apache-2.0 OR MIT` | `MIT` |
| [zeroize_derive 1.5.0](https://crates.io/crates/zeroize_derive/1.5.0) | `Apache-2.0 OR MIT` | `MIT` |
| [zip 9.9.0](https://crates.io/crates/zip/9.9.0) | `MIT` | `MIT` |
| [zlib-rs 0.6.9](https://crates.io/crates/zlib-rs/0.6.9) | `Zlib` | `Zlib` |
| [zmij 1.0.23](https://crates.io/crates/zmij/1.0.23) | `MIT` | `MIT` |
