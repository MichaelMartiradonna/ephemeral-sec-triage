output "instance_id" {
  description = "Ephemeral GPU EC2 instance ID."
  value       = aws_instance.gpu_triage.id
}

output "public_ip" {
  description = "Public IPv4 address for scoped operator SSH tunneling (when allowed_ssh_cidr is set)."
  value       = aws_instance.gpu_triage.public_ip
}

output "instance_type" {
  description = "Provisioned single-GPU EC2 instance type."
  value       = aws_instance.gpu_triage.instance_type
}

output "dead_mans_switch_minutes" {
  description = "Hard OS-level shutdown + EC2 terminate TTL in minutes."
  value       = var.ttl_minutes
}

output "vllm_local_endpoint" {
  description = "Localhost-only vLLM OpenAI-compatible API endpoint (accessed via SSM port-forward)."
  value       = "http://127.0.0.1:8000/v1"
}

output "ssm_port_forward_command" {
  description = "Operator command to tunnel local port 8000 to the GPU host without opening public ports."
  value       = "aws ssm start-session --target ${aws_instance.gpu_triage.id} --document-name AWS-StartPortForwardingSession --parameters '{\"portNumber\":[\"8000\"],\"localPortNumber\":[\"8000\"]}' --region ${var.aws_region}"
}
