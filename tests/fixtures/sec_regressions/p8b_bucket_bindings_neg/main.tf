variable "pick" {
  type = string
}

resource "aws_s3_bucket" "alpha" {
  for_each = toset(["a", "b"])
  bucket   = each.key
}

resource "aws_s3_bucket_public_access_block" "alpha_a" {
  for_each = {
    a = aws_s3_bucket.alpha["a"].id
  }
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "alpha_a" {
  for_each = {
    a = aws_s3_bucket.alpha["a"].id
  }
  bucket = each.value

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket" "maybe" {
  for_each = toset(["x", "y"])
  bucket   = each.key
}

resource "aws_s3_bucket_public_access_block" "maybe" {
  for_each                = toset(["x", "y"])
  bucket                  = aws_s3_bucket.maybe[var.pick].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket" "bare" {
  bucket = "p8b-bare"
}
