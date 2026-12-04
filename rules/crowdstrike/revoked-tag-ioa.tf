# agent-tag: Falcon Custom IOA rule group for revoked tag ids, as terraform.
# STATUS: NOT tested against a live tenant; syntax follows the docs and example of the
# crowdstrike_ioa_rule_group resource in terraform-provider-crowdstrike v1.3.1 (docs/resources/ioa_rule_group.md)
# and was never run through terraform validate or plan. Read revoked-tag-ioa.txt first.
#
# Create: put the regex lines of `agent-tag list --revoked --format falcon` in var.revoked_patterns
# (one list item per output line; one rule is made per item), then terraform apply.
# Update: regenerate the list after each `agent-tag pull`, apply again. A rule's type cannot change,
# and local_key keeps each rule's identity when the number of lines changes.
# Other platforms: copy the group and set platform to "Linux" or "Mac". The provider has no
# attribute for the Falcon "Block Execution" action, only Monitor, Detect and Kill Process.

terraform {
  required_providers {
    crowdstrike = {
      source = "registry.terraform.io/crowdstrike/crowdstrike"
    }
  }
}

# REPLACE: the output lines of `agent-tag list --revoked --format falcon`. The placeholder is a
# valid id that no key issues, so until you replace it the rule matches nothing.
variable "revoked_patterns" {
  type    = list(string)
  default = [".*(agt2_00000000000000000000000000000000_0000000000000000).*"]
}

# monitor writes an event only, detect raises a detection, block is "Kill Process".
variable "revoked_action" {
  type    = string
  default = "Detect"
}

resource "crowdstrike_ioa_rule_group" "agent_tag_revoked_windows" {
  name        = "agent-tag revoked tags"
  platform    = "Windows"
  description = "Process launches whose command line names a revoked agent-tag tag id."
  comment     = "Managed by terraform from agent-tag list --revoked --format falcon"
  enabled     = true

  rules = [
    for i, pattern in var.revoked_patterns : {
      local_key        = "revoked-${i}"
      name             = "agent-tag: revoked tag id on a command line (${i + 1} of ${length(var.revoked_patterns)})"
      description      = "A command line holds a tag id that its owner revoked. A tag id on a command line is a claim, not a verdict."
      comment          = "Managed by terraform"
      pattern_severity = "high"
      type             = "Process Creation"
      action           = var.revoked_action
      enabled          = true

      command_line = {
        include = pattern
      }
    }
  ]
}
