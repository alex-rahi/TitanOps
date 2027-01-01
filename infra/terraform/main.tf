terraform {
  required_version = ">= 1.6"
  required_providers {
    kubernetes = {
      source  = "hashicorp/kubernetes"
      version = "~> 2.36"
    }
  }
}
variable "kubeconfig_path" {
  type    = string
  default = "~/.kube/config"
}
variable "kube_context" {
  type        = string
  description = "Explicit context of an existing authorized Kubernetes cluster."
}
provider "kubernetes" {
  config_path    = pathexpand(var.kubeconfig_path)
  config_context = var.kube_context
}
# Namespace is owned by Kustomize/Argo CD, not Terraform.
data "kubernetes_namespace" "titanops" {
  metadata { name = "titanops" }
}
resource "kubernetes_resource_quota" "titanops" {
  metadata {
    name      = "titanops-quota"
    namespace = data.kubernetes_namespace.titanops.metadata[0].name
  }
  spec {
    hard = {
      "requests.cpu"    = "2"
      "requests.memory" = "2Gi"
      "limits.cpu"      = "4"
      "limits.memory"   = "4Gi"
      "pods"            = "5"
    }
  }
}
output "namespace" {
  value = data.kubernetes_namespace.titanops.metadata[0].name
}
