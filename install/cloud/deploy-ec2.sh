#!/usr/bin/env bash
# deploy-ec2.sh - Velociraptor server on an AWS EC2 Ubuntu 24.04 instance.
#
# Needs: AWS CLI v2 configured (aws configure / SSO), an existing EC2 key pair, and the
# CIDR ranges your endpoints connect from. Uses the default VPC unless SUBNET_ID is set.
#
#   KEY_NAME=my-key ADMIN_CIDR=203.0.113.10/32 CLIENT_CIDRS="203.0.113.0/24" \
#   ./install/cloud/deploy-ec2.sh
#
# Creates: security group (22 from ADMIN_CIDR, 8000 from CLIENT_CIDRS), an Elastic IP,
# the instance (bootstrap via user-data), and associates the Elastic IP.
#
# Why an Elastic IP first: the server address is written into every client's config.
# EC2's default public IP/DNS changes on stop/start; an Elastic IP does not, and we know
# it before launch, so user-data can use it.
set -euo pipefail

REGION="${REGION:-$(aws configure get region || echo us-east-1)}"
NAME="${NAME:-velociraptor-srv}"
TYPE="${TYPE:-t3.large}"                  # 2 vCPU / 8 GB
: "${KEY_NAME:?set KEY_NAME to an existing EC2 key pair name}"
: "${ADMIN_CIDR:?set ADMIN_CIDR to your own address, e.g. 203.0.113.10/32}"
: "${CLIENT_CIDRS:?set CLIENT_CIDRS to the ranges your endpoints connect from (space separated)}"
# Canonical publishes the current Ubuntu 24.04 AMI as an SSM parameter; resolve:ssm picks it at launch.
AMI="resolve:ssm:/aws/service/canonical/ubuntu/server/24.04/stable/current/amd64/hvm/ebs-gp3/ami-id"
AWS="aws --region $REGION"
HERE="$(cd "$(dirname "$0")" && pwd)"

VPC_ID="${VPC_ID:-$($AWS ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)}"
echo "== security group in $VPC_ID"
SG=$($AWS ec2 create-security-group --group-name "${NAME}-sg" --description "Velociraptor server" \
      --vpc-id "$VPC_ID" --query GroupId --output text)
$AWS ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 22 --cidr "$ADMIN_CIDR" >/dev/null
for c in $CLIENT_CIDRS; do
  $AWS ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 8000 --cidr "$c" >/dev/null
done

echo "== Elastic IP"
read -r ALLOC EIP < <($AWS ec2 allocate-address --domain vpc --query '[AllocationId,PublicIp]' --output text)

USERDATA=$(mktemp)
{
  echo '#!/usr/bin/env bash'
  echo "export PUBLIC_HOSTNAME='$EIP'"
  [[ -n "${VELO_SHA256:-}" ]] && echo "export VELO_SHA256='$VELO_SHA256'"
  [[ -n "${VELO_VERSION:-}" ]] && echo "export VELO_VERSION='$VELO_VERSION'"
  tail -n +2 "$HERE/velociraptor-server-linux.sh"
} > "$USERDATA"

echo "== instance ($TYPE)"
SUBNET_ARG=(); [[ -n "${SUBNET_ID:-}" ]] && SUBNET_ARG=(--subnet-id "$SUBNET_ID")
IID=$($AWS ec2 run-instances --image-id "$AMI" --instance-type "$TYPE" --key-name "$KEY_NAME" \
      --security-group-ids "$SG" "${SUBNET_ARG[@]}" \
      --block-device-mappings 'DeviceName=/dev/sda1,Ebs={VolumeSize=64,VolumeType=gp3,Encrypted=true}' \
      --metadata-options 'HttpTokens=required' \
      --user-data "file://$USERDATA" \
      --tag-specifications "ResourceType=instance,Tags=[{Key=Name,Value=$NAME}]" \
      --query 'Instances[0].InstanceId' --output text)
rm -f "$USERDATA"
$AWS ec2 wait instance-running --instance-ids "$IID"
$AWS ec2 associate-address --instance-id "$IID" --allocation-id "$ALLOC" >/dev/null

cat <<EOF

Instance $IID, address $EIP. First boot takes 1-3 minutes. Then:

  ssh -i <your-key>.pem -L 8889:127.0.0.1:8889 -L 8001:127.0.0.1:8001 ubuntu@$EIP
  sudo -u velociraptor velociraptor --config /etc/velociraptor/server.config.yaml user add <name> --role administrator
  sudo systemctl restart velociraptor
  ssh -i <your-key>.pem ubuntu@$EIP sudo cat /etc/velociraptor/client.config.yaml > client.config.yaml
  ssh -i <your-key>.pem ubuntu@$EIP sudo cat /etc/velociraptor/api.config.yaml > api.config.yaml
  python scripts/stack.py --api api.config.yaml publish artifacts/build

Tear down:
  $AWS ec2 terminate-instances --instance-ids $IID
  $AWS ec2 wait instance-terminated --instance-ids $IID
  $AWS ec2 release-address --allocation-id $ALLOC
  $AWS ec2 delete-security-group --group-id $SG
EOF
