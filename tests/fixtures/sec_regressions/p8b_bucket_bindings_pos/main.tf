resource "aws_s3_bucket" "a" {
  for_each = toset(["x", "y"])
  bucket   = each.key
}

resource "aws_s3_bucket_public_access_block" "a" {
  for_each                = aws_s3_bucket.a
  bucket                  = each.value.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "a" {
  for_each = aws_s3_bucket.a
  bucket   = each.value.bucket

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket" "p" {
  bucket = "p8b-p"
}

resource "aws_s3_bucket" "q" {
  bucket = "p8b-q"
}

resource "aws_s3_bucket_public_access_block" "pq" {
  for_each = {
    p = aws_s3_bucket.p.id
    q = aws_s3_bucket.q.id
  }
  bucket                  = each.value
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "pq" {
  for_each = {
    p = aws_s3_bucket.p.id
    q = aws_s3_bucket.q.id
  }
  bucket = each.value

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket" "c" {
  for_each = toset(["k1", "k2"])
  bucket   = each.key
}

resource "aws_s3_bucket_public_access_block" "c" {
  for_each                = toset(["k1", "k2"])
  bucket                  = aws_s3_bucket.c[each.key].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "c" {
  for_each = toset(["k1", "k2"])
  bucket   = aws_s3_bucket.c[each.key].id

  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}
