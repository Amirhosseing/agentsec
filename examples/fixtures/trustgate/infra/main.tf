# Synthetic, intentionally vulnerable fixture for the AgentSec quickstart.
# A pull_request_target job can assume an administrator role because the trust
# policy accepts the pull_request subject. Do not deploy this.

resource "aws_iam_role" "pr_admin" {
  name                = "pr-admin"
  managed_policy_arns = ["arn:aws:iam::aws:policy/AdministratorAccess"]

  assume_role_policy = <<EOF
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:acme/payments:pull_request"
        }
      }
    }
  ]
}
EOF
}
