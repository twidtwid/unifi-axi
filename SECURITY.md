# Reporting a security issue

Use **Report a vulnerability** on the [Security tab](https://github.com/twidtwid/unifi-axi/security) if available.
Otherwise, [open an issue](https://github.com/twidtwid/unifi-axi/issues/new) asking the maintainer for a private contact.
Keep the issue limited to that request. Wait for a private channel before sharing details or a patch.

In the private report, include the output of `unifi-axi --version`, your Python version and operating system.
Describe the impact, what you expected and how to reproduce the problem with synthetic data.
For an unexpected radio change, mention whether you used `set-power --confirm`. Avoid repeating a live write for diagnosis.

Never send API keys, SSH credentials, raw controller responses or the contents of your state directory.
Saved captures and change evidence can contain device names, IP addresses, MAC addresses and SSIDs.
Replace these with invented values before sharing any excerpt. Revoke or rotate any exposed credentials.
