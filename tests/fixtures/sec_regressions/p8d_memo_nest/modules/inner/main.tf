variable "elevated" { type = bool }
output "actions" { value = var.elevated ? ["*"] : ["s3:GetObject"] }
