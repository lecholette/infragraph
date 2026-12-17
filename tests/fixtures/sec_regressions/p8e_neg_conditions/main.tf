variable "account" {
  type = string
}

variable "principal" {
  type = string
}

data "aws_sns_topic" "ext" {
  name = "p8e-ext"
}

resource "aws_sns_topic" "t" {
  name = "p8e-src"
}

resource "aws_sqs_queue" "q_data" {
  name = "p8e-q-data"
}

resource "aws_sqs_queue_policy" "p_data" {
  queue_url = aws_sqs_queue.q_data.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "sns.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_data.arn
        Condition = {
          ArnEquals = {
            "aws:SourceArn" = data.aws_sns_topic.ext.arn
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_ifexists" {
  name = "p8e-q-ifexists"
}

resource "aws_sqs_queue_policy" "p_ifexists" {
  queue_url = aws_sqs_queue.q_ifexists.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_ifexists.arn
        Condition = {
          StringEqualsIfExists = {
            "aws:PrincipalOrgID" = "o-abc1234567"
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_forany" {
  name = "p8e-q-forany"
}

resource "aws_sqs_queue_policy" "p_forany" {
  queue_url = aws_sqs_queue.q_forany.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_forany.arn
        Condition = {
          "ForAnyValue:StringEquals" = {
            "aws:PrincipalOrgID" = ["o-abc1234567"]
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_stringlike" {
  name = "p8e-q-stringlike"
}

resource "aws_sqs_queue_policy" "p_stringlike" {
  queue_url = aws_sqs_queue.q_stringlike.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_stringlike.arn
        Condition = {
          StringLike = {
            "aws:SourceAccount" = "123456789012"
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_arnlike" {
  name = "p8e-q-arnlike"
}

resource "aws_sqs_queue_policy" "p_arnlike" {
  queue_url = aws_sqs_queue.q_arnlike.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "sns.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_arnlike.arn
        Condition = {
          ArnLike = {
            "aws:SourceArn" = "arn:aws:sns:us-east-1:123456789012:t"
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_wildcard" {
  name = "p8e-q-wildcard"
}

resource "aws_sqs_queue_policy" "p_wildcard" {
  queue_url = aws_sqs_queue.q_wildcard.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_wildcard.arn
        Condition = {
          StringEquals = {
            "aws:SourceArn" = "arn:aws:sns:us-east-1:123456789012:*"
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_var" {
  name = "p8e-q-var"
}

resource "aws_sqs_queue_policy" "p_var" {
  queue_url = aws_sqs_queue.q_var.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_var.arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = var.account
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_s3literal" {
  name = "p8e-q-s3literal"
}

resource "aws_sqs_queue_policy" "p_s3literal" {
  queue_url = aws_sqs_queue.q_s3literal.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "sns.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_s3literal.arn
        Condition = {
          ArnEquals = {
            "aws:SourceArn" = "arn:aws:s3:::bucket"
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_mixed" {
  name = "p8e-q-mixed"
}

resource "aws_sqs_queue_policy" "p_mixed" {
  queue_url = aws_sqs_queue.q_mixed.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_mixed.arn
        Condition = {
          StringEquals = {
            "aws:PrincipalOrgID" = "o-abc1234567"
          }
        }
      },
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:DeleteMessage"
        Resource  = aws_sqs_queue.q_mixed.arn
      }
    ]
  })
}

resource "aws_sqs_queue" "q_mixed_values" {
  name = "p8e-q-mixed-values"
}

resource "aws_sqs_queue_policy" "p_mixed_values" {
  queue_url = aws_sqs_queue.q_mixed_values.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = "*"
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_mixed_values.arn
        Condition = {
          StringEquals = {
            "aws:SourceAccount" = ["123456789012", "*"]
          }
        }
      }
    ]
  })
}

resource "aws_sqs_queue" "q_unknown_principal" {
  name = "p8e-q-unknown-principal"
}

resource "aws_sqs_queue_policy" "p_unknown_principal" {
  queue_url = aws_sqs_queue.q_unknown_principal.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = var.principal
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q_unknown_principal.arn
        Condition = {
          StringEquals = {
            "aws:PrincipalOrgID" = "o-abc1234567"
          }
        }
      }
    ]
  })
}
