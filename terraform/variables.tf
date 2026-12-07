variable "project_name" {
  description = "Short name prefix for ephemeral triage resources."
  type        = string
  default     = "ephemeral-sec-triage"
}

variable "aws_region" {
  description = "AWS region for the ephemeral single-GPU triage node."
  type        = string
  default     = "us-east-1"
}

variable "instance_type" {
  description = "Single-GPU EC2 instance type (e.g., g5.xlarge A10G 24GB or g4dn.xlarge T4 16GB)."
  type        = string
  default     = "g5.xlarge"

  validation {
    condition     = contains(["g5.xlarge", "g4dn.xlarge"], var.instance_type)
    error_message = "Only single-GPU cost-capped instance types (g5.xlarge, g4dn.xlarge) are allowed."
  }
}

variable "ttl_minutes" {
  description = "Hard dead-man's-switch TTL in minutes (1 to 30 max). Triggers OS shutdown -h and EC2 termination."
  type        = number
  default     = 30

  validation {
    condition     = var.ttl_minutes >= 1 && var.ttl_minutes <= 30
    error_message = "ttl_minutes must be between 1 and 30 to enforce the hard 30-minute cost guardrail."
  }
}

variable "vllm_image" {
  description = "Containerized vLLM OpenAI-compatible server image."
  type        = string
  default     = "vllm/vllm-openai:v0.6.6.post1"
}

variable "vllm_model" {
  description = "Open-weight coding/security model served by vLLM on localhost."
  type        = string
  default     = "Qwen/Qwen2.5-Coder-7B-Instruct-AWQ"
}

variable "allowed_ssh_cidr" {
  description = "Optional single operator /32 CIDR for SSH tunneling. Leave null (default) to keep 0 public ingress ports and use AWS SSM Session Manager."
  type        = string
  default     = null

  validation {
    condition     = var.allowed_ssh_cidr == null ? true : var.allowed_ssh_cidr != "0.0.0.0/0"
    error_message = "0.0.0.0/0 SSH ingress is strictly forbidden. Use null (SSM Session Manager) or a single /32 operator IP."
  }
}

variable "ssh_key_name" {
  description = "Optional EC2 key pair name (only used if allowed_ssh_cidr is set)."
  type        = string
  default     = null
}

variable "root_volume_gb" {
  description = "Ephemeral GP3 root volume size in GB (deleted automatically on termination)."
  type        = number
  default     = 100

  validation {
    condition     = var.root_volume_gb >= 60 && var.root_volume_gb <= 150
    error_message = "root_volume_gb must be between 60 and 150 GB."
  }
}
