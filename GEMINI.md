# VirtualBox MCP Server Guidance

You have access to the `virtualbox-manager` MCP server for managing local Oracle VirtualBox VMs via `VBoxManage`.

## Operational Rules

1. Inspect state first with `list_vms` and `get_vm_info` before mutating or starting/stopping VMs.
2. Take a snapshot (`manage_snapshot` with `action="take"`) before running risky or destructive commands inside a guest VM.
3. Never pass `confirm=True` to `delete_vm` or `manage_range_snapshots` (`action="revert"`) unless the user explicitly asks to delete or revert.
4. Prefer the configured `VBOX_GUEST_USER` and `VBOX_GUEST_PASSWORD` extension settings rather than asking the user to paste credentials in chat.
5. Never echo guest passwords or API tokens in your responses.
