# Part 3, task 2 – Target design

```mermaid
flowchart LR
  subgraph Today
    D1[Developer] -- value in DM --> P1[Platform engineer laptop<br/>cluster-admin kubeconfig]
    P1 -- kubectl create secret --> K1[(K8s Secret, hand-made)]
    P1 -- copy --> N1[Password-manager note<br/>all engineers]
    G1[GitHub Actions, every PR] -- static key gha-deploy<br/>secretsmanager:* ecr:* --> AWS1[AWS]
  end
  subgraph Target
    D2[Developer PR] --> GIT[platform-gitops<br/>secret NAME + ExternalSecret, never values]
    D2 -. write-only role, value straight in .-> SM
    SM[(Secrets Manager<br/>prod/svc/*, per-service KMS key,<br/>resource policy: named roles only)]
    ROT[Rotation Lambda<br/>alternating users] -->|new version| SM
    ROT -->|ALTER ROLE| RDS[(RDS orders-db)]
    GIT --> ARGO[Argo CD project per team<br/>no raw Secrets]
    ARGO --> NS
    subgraph EKS namespace orders
      NS[SecretStore + ExternalSecret] -->|IRSA as SA orders-api| SM
      NS --> KS[(K8s Secret orders-api-db)]
      KS --> RL[Reloader: rolling restart on change]
      RL --> POD[orders-api pods x3]
      POD --> RDS
    end
    CI[GitHub Actions main + env production] -->|OIDC, 1 h, push one ECR repo| ECR[(ECR immutable)]
    CI -->|digest commit| GIT
  end
```

**Who can read what:** the `orders-api` pod role reads only `prod/orders-api/db` (IAM, key policy and secret policy all agree). The rotation role writes it. Break-glass (two-person approval, paged) can read it. Platform admins administer the key and the secret but **cannot read values**. CI cannot read any secret. Developers write values but do not read prod values.

## Why AWS Secrets Manager + External Secrets for a 3-person team

- **Nothing to operate:** no Vault cluster to make highly available, unseal, back up and upgrade. ESO is one controller.
- **Rotation is built in:** AWS ships the RDS rotation functions (multi-user Postgres) and Secrets Manager runs the schedule and version stages.
- **Access is IAM**, which the team already uses (IRSA, OIDC, Identity Center), and **every read is in CloudTrail**. That is ready-made SOC 2 / ISO 27001 evidence.
- **Cost:** about $0.40 per secret per month plus API calls, roughly $40–60/month for ~25 services.

**Rejected:** *HashiCorp Vault*: dynamic DB credentials are better, but running it well is a job for a team we do not have. *SOPS + KMS*: values live in git, rotation means commits, anyone with the KMS decrypt grant can read all of them, and there is no per-read audit. *Sealed Secrets*: tied to one cluster's key, no rotation, no audit.
