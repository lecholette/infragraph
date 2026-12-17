variable "name" {
  type = string
}

resource "aws_sns_topic" "t" {
  name = "p8e-${var.name}"
}

resource "aws_sqs_queue" "q" {
  name = "p8e-${var.name}"
}

resource "aws_sqs_queue_policy" "p" {
  queue_url = aws_sqs_queue.q.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect    = "Allow"
        Principal = { Service = "sns.amazonaws.com" }
        Action    = "sqs:SendMessage"
        Resource  = aws_sqs_queue.q.arn
        Condition = {
          ArnEquals = {
            "aws:SourceArn" = aws_sns_topic.t.arn
          }
        }
      }
    ]
  })
}
