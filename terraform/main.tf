data "aws_vpc" "default" {
  default = true
}

data "aws_ami" "deep_learning_gpu" {
  most_recent = true
  owners      = ["amazon"]

  filter {
    name   = "name"
    values = ["Deep Learning Base OSS Nvidia Driver GPU AMI (Ubuntu 22.04) *"]
  }

  filter {
    name   = "architecture"
    values = ["x86_64"]
  }
}

resource "aws_security_group" "gpu_triage" {
  name_prefix = "${var.project_name}-sg-"
  description = "Least-privilege SG for ephemeral GPU vLLM triage node (zero public vLLM exposure)"
  vpc_id      = data.aws_vpc.default.id

  # vLLM binds strictly to 127.0.0.1:8000; NO public port 8000 ingress is ever opened.
  dynamic "ingress" {
    for_each = var.allowed_ssh_cidr != null ? [var.allowed_ssh_cidr] : []
    content {
      description = "Scoped operator SSH tunnel only"
      from_port   = 22
      to_port     = 22
      protocol    = "tcp"
      cidr_blocks = [ingress.value]
    }
  }

  egress {
    description = "DNS (UDP) to VPC resolver"
    from_port   = 53
    to_port     = 53
    protocol    = "udp"
    cidr_blocks = [data.aws_vpc.default.cidr_block]
  }

  egress {
    description = "DNS (TCP) to VPC resolver"
    from_port   = 53
    to_port     = 53
    protocol    = "tcp"
    cidr_blocks = [data.aws_vpc.default.cidr_block]
  }

  # Ephemeral node pulls vLLM container image & Hugging Face weights over TCP 443 only; all non-443/53 egress is blocked.
  # trivy:ignore:AVD-AWS-0104
  egress {
    description = "HTTPS egress for container image and Hugging Face model weights"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  lifecycle {
    create_before_destroy = true
  }
}

data "aws_iam_policy_document" "ec2_assume_role" {
  statement {
    effect  = "Allow"
    actions = ["sts:AssumeRole"]

    principals {
      type        = "Service"
      identifiers = ["ec2.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "gpu_triage" {
  name_prefix        = "${var.project_name}-role-"
  assume_role_policy = data.aws_iam_policy_document.ec2_assume_role.json
}

# Least-privilege SSM-only access for port-forwarding localhost:8000 without public SSH.
resource "aws_iam_role_policy_attachment" "ssm_core" {
  role       = aws_iam_role.gpu_triage.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_instance_profile" "gpu_triage" {
  name_prefix = "${var.project_name}-profile-"
  role        = aws_iam_role.gpu_triage.name
}

# Ephemeral single-node stack runs in default VPC without a $32/mo NAT Gateway (0 public vLLM ports; /32-only SSH).
# trivy:ignore:AVD-AWS-0009
# trivy:ignore:AVD-AWS-0164
# nosemgrep: terraform.aws.security.aws-ec2-has-public-ip.aws-ec2-has-public-ip
resource "aws_instance" "gpu_triage" {
  ami                         = data.aws_ami.deep_learning_gpu.id
  instance_type               = var.instance_type
  vpc_security_group_ids      = [aws_security_group.gpu_triage.id]
  iam_instance_profile        = aws_iam_instance_profile.gpu_triage.name
  key_name                    = var.ssh_key_name
  associate_public_ip_address = true

  # Critical dead-man's-switch companion: OS `shutdown -h +30` terminates the instance instead of leaving it stopped.
  instance_initiated_shutdown_behavior = "terminate"

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  # Encrypted with default AWS-managed EBS key ($0); a KMS CMK adds $1/mo + a 7-day deletion window.
  # trivy:ignore:AVD-AWS-0131
  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.root_volume_gb
    encrypted             = true
    delete_on_termination = true
  }

  user_data_base64 = base64encode(
    templatefile("${path.module}/cloud-init/bootstrap-vllm.sh.tftpl", {
      ttl_minutes = var.ttl_minutes
      vllm_image  = var.vllm_image
      vllm_model  = var.vllm_model
    })
  )

  tags = {
    Name = "${var.project_name}-gpu"
  }
}
