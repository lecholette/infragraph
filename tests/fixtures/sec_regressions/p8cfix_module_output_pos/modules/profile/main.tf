variable "elevated" {
  type = bool
}

output "statement" {
  value = {
    actions   = var.elevated ? ["*"] : ["s3:GetObject"]
    resources = var.elevated ? ["*"] : ["arn:aws:s3:::reports/*"]
  }
}
