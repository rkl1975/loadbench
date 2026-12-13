# AWS Signature Version 4 test vectors (vendored subset)

These fixtures are an unmodified subset of the official AWS SigV4 signing test
suite, consumed by `crates/loadbench-core/tests/integration/sigv4_vectors.rs` to check that
`loadbench_core::transport::sigv4` produces byte-identical canonical requests,
strings-to-sign, and `Authorization` headers.

- **Source:** <https://github.com/awslabs/aws-c-auth/tree/fb4ec3c199bacbb7872853eb4c574dd2de9267a2/tests/aws-signing-test-suite/v4>
- **Ref:** `awslabs/aws-c-auth` commit `fb4ec3c199bacbb7872853eb4c574dd2de9267a2`
- **Files kept per case:** `context.json`, `request.txt`,
  `header-canonical-request.txt`, `header-string-to-sign.txt`,
  `header-signed-request.txt`, `header-signature.txt` (the `query-*` presigned-URL
  variants are not vendored).
- **Credentials:** the suite's public documentation example values
  (`AKIDEXAMPLE` / `wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY`, region `us-east-1`,
  service `service`, timestamp `2015-08-30T12:36:00Z`). They are not real secrets.

Cases intentionally not vendored: `get-header-value-multiline` (obs-fold header
values cannot be represented in an `http::HeaderMap`) and `post-sts-header-after`
(`omit_session_token: true`, i.e. the token is appended *after* signing; loadbench
always signs `x-amz-security-token` inside `SignedHeaders`).

## License

Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.

Licensed under the Apache License, Version 2.0 (the "License"); you may not use
these files except in compliance with the License. You may obtain a copy of the
License at <http://www.apache.org/licenses/LICENSE-2.0>.

Unless required by applicable law or agreed to in writing, software distributed
under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR
CONDITIONS OF ANY KIND, either express or implied. See the License for the
specific language governing permissions and limitations under the License.
