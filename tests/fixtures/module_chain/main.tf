terraform {
  required_version = ">= 1.5.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region = "us-east-1"
}

variable "vpc_cidr" {
  description = "CIDR block for the VPC"
  type        = string
  default     = "10.10.0.0/16"
}

variable "public_subnet_cidr" {
  description = "CIDR block for the public subnet"
  type        = string
  default     = "10.10.1.0/24"
}

variable "certificate_arn" {
  description = "ACM certificate ARN for the HTTPS listener"
  type        = string
  default     = "arn:aws:acm:us-east-1:123456789012:certificate/00000000-0000-0000-0000-000000000000"
}

variable "app_port" {
  description = "Port the application target group listens on"
  type        = number
  default     = 8080
}

module "network" {
  source             = "./modules/network"
  vpc_cidr           = var.vpc_cidr
  public_subnet_cidr = var.public_subnet_cidr
}

module "app" {
  source          = "./modules/app"
  vpc_id          = module.network.vpc_id
  subnet_id       = module.network.public_subnet_id
  certificate_arn = var.certificate_arn
  app_port        = var.app_port
}

output "vpc_id" {
  description = "VPC created by the network module"
  value       = module.network.vpc_id
}

output "load_balancer_dns_name" {
  description = "DNS name of the application load balancer"
  value       = module.app.load_balancer_dns_name
}
