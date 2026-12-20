# Voice AI — infrastructure (Terraform)

Terraform for the AWS side of the Voice AI receptionist: two AWS accounts (non-prod with dev, qa and staging;
production), each with its own VPC, private EKS cluster, ECR, CI roles and per-environment data layer (RDS PostgreSQL,
ElastiCache, S3, Secrets Manager). Terraform ≥ 1.11 with S3-native state locking, reusable modules, one state per
layer; plans are reviewed and applied through GitHub Actions with OIDC (no AWS access keys).

| Repository | Role |
|---|---|
| [voice-ai-application](https://github.com/Voice-AI-JZ/voice-ai-application) | application, Helm chart, CI and release, **operator documentation** |
| **voice-ai-infrastructure** (this one) | AWS infrastructure of both accounts |
| [voice-ai-gitops-nonprod](https://github.com/Voice-AI-JZ/voice-ai-gitops-nonprod) | desired state of dev, qa and staging (Argo CD, non-prod cluster) |
| [voice-ai-gitops-prod](https://github.com/Voice-AI-JZ/voice-ai-gitops-prod) | desired state of production (Argo CD, production cluster) |

Start with the [setup guide](https://github.com/Voice-AI-JZ/voice-ai-application/blob/main/docs/aws/setup-guide.md) (empty
accounts to production, teardown) and the
[Terraform reference](https://github.com/Voice-AI-JZ/voice-ai-application/blob/main/docs/aws/terraform.md). Locally the four
repositories sit side by side in one folder; paths such as `voice-ai-application/docs/aws/github.md` in comments refer to that
layout.

```
bootstrap ─► foundation ─► platform ─► data-<env> ─► (GitOps bootstrap, Argo CD syncs the application)
 state bucket   VPC, EKS,     Helm: LBC, ESO,  RDS, ElastiCache, S3,
 OIDC provider  ECR, CI roles metrics-server,  secrets, workload roles,
 TF roles       admin/runner  CA, Argo CD,     Pod Identity, ACM, alarms
                hosts, budget baseline chart
```

| Path | What |
|---|---|
| `modules/` | Reusable modules: `bootstrap`, `network`, `eks-cluster`, `ecr`, `github-oidc-roles`, `admin-host`, `budget`, `rds-postgres`, `elasticache`, `s3-documents`, `app-environment`, `eks-platform` |
| `live/nonprod/{bootstrap,foundation,platform,data-dev,data-qa,data-staging}` | Non-production account: one shared EKS cluster, one data layer per environment |
| `live/production/{bootstrap,foundation,platform,data-production}` | Production account |
| `charts/platform-baseline/` | Terraform-owned cluster baseline (namespaces, quotas, default-deny policies, ClusterSecretStores, StorageClass) |
| `scripts/` | `bootstrap-account.sh`, `check-account.sh`, `populate_secrets.py` (+ the reference file `secrets.example.toml`, tests in `scripts/tests/`), `db-bootstrap.sh`/`.sql`, `runner-setup.sh`, `teardown-workloads.sh` |
| `.github/workflows/` | `terraform-checks.yaml` (PRs), `terraform-deploy.yaml` (plan → approved apply, or destroy, of one layer) |

## Execution order (first time, per account)
1. `scripts/bootstrap-account.sh <nonprod|production> <account-id>` (administrator credentials; local state, then
   migrated into the bucket it creates). Put the outputs into the GitHub environments
   ([github.md](https://github.com/Voice-AI-JZ/voice-ai-application/blob/main/docs/aws/github.md)).
2. `foundation` (GitHub-hosted runner, `terraform-deploy` workflow or locally with the apply role).
3. Register the self-hosted runner on the runner instance (`scripts/runner-setup.sh <account> …`, via SSM; label
   `voiceai-vpc-<account>`).
4. `platform` (self-hosted runner: needs the private EKS endpoint).
5. Secret values: copy `scripts/secrets.example.toml` to your workstation (outside any clone, mode 600), fill it and
   run `python3 scripts/populate_secrets.py <file> --account <nonprod|production> --profile <admin profile>`. It
   writes the platform secrets now and skips the environment secrets until their layers exist.
6. `data-<env>` for each environment, then `scripts/db-bootstrap.sh` on the admin host and the same
   `populate_secrets.py` command again (it writes only what changed).
7. Production only: re-apply the non-prod `foundation` with `production_promotion_role_arns` (cross-account pull).

Teardown (reverse order): `scripts/teardown-workloads.sh` on each admin host (Argo CD root, workloads, ALBs, volumes), then per
layer `"allow_destroy": true` in `TF_VARS` → apply → `terraform-deploy` with operation `destroy`: data layers,
platform, foundation. Bootstrap stays. Step by step: setup guide section 11.

Every root refuses to run against another account (`allowed_account_ids`), locks its state with an S3 lock object
(`use_lockfile = true`) and pins Terraform, provider and module versions (lock files hold linux_amd64, darwin_arm64
and windows_amd64 hashes).

## Validate
```bash
terraform fmt -check -recursive
for d in modules/*/ live/*/*/; do terraform -chdir=$d init -backend=false && terraform -chdir=$d validate; done
tflint --init && tflint --recursive
checkov --directory . --framework terraform --config-file .checkov.yaml
shellcheck scripts/*.sh
```
