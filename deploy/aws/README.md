# Deploy to AWS (ECS Fargate)

A minimal, low-cost deployment of the attack-triage API: one Fargate task in your default VPC, logs in CloudWatch, the API key (optional) in Secrets Manager, and access limited to your IP.

```bash
cd deploy/aws
terraform init
terraform apply -var "allowed_cidr=$(curl -s https://checkip.amazonaws.com)/32"
# optional: -var "anthropic_api_key=sk-ant-..." to enable the LLM modes

# get the task's public IP, then call the API
eval "$(terraform output -raw find_public_ip)"   # prints the IP
curl http://<ip>:8000/readyz

terraform destroy   # when finished: a running task costs about $0.04/hour
```

Prerequisites: an AWS account with credentials configured (`aws configure`), and the GHCR image set to public (GitHub > Packages > attack-triage > Package settings > Change visibility) or `-var image=...` pointing at an image AWS can pull.

Not included on purpose: a load balancer, NAT gateway, HTTPS and autoscaling. They are what you would add for production, and they cost money while idle.
