output "cluster" {
  value = aws_ecs_cluster.this.name
}

output "service" {
  value = aws_ecs_service.app.name
}

output "find_public_ip" {
  description = "Fargate tasks get a new public IP each time they start; this prints the current one."
  value       = <<-EOT
    TASK=$(aws ecs list-tasks --cluster ${aws_ecs_cluster.this.name} --service-name ${aws_ecs_service.app.name} --region ${var.region} --query 'taskArns[0]' --output text)
    ENI=$(aws ecs describe-tasks --cluster ${aws_ecs_cluster.this.name} --tasks $TASK --region ${var.region} --query "tasks[0].attachments[0].details[?name=='networkInterfaceId'].value" --output text)
    aws ec2 describe-network-interfaces --network-interface-ids $ENI --region ${var.region} --query 'NetworkInterfaces[0].Association.PublicIp' --output text
  EOT
}
