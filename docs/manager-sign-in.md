# Use Agent Manager for the Gateway console

This option requires coordinated source builds of this product and Agent Manager. For an unmanaged installation, leave the profile and marker absent and follow the normal sign-in instructions.

## Enable managed sign-in

1. Provision the local identities and roles before switching. Set `GATEWAY_HTTPS_ORIGIN` to the console origin. Omit `GATEWAY_OPERATOR_SSO_CONFIG`. Proxy only the admin listener. Map each subject to an enabled local operator account. Its viewer, operator or owner role controls the available actions. Keep workload authentication on the dedicated agent listener.
2. Follow `docs/managed-products.md` in the Agent Manager source tree. Use a dedicated HTTPS hostname and a private backend. Register the exact callback at `/auth/manager/callback` and grant **Member** on the corresponding application in Manager. Keep each application's browser cookies and client secret separate.
3. Stop the service and put the private `manager-auth.json` profile in the private parent directory of `GATEWAY_OPERATOR_DB`. Set file permissions to 0600 and use the account that runs the service. Set the profile's issuer to the Manager audience and map immutable Manager account IDs to the exact local names. Restart the service.
4. Open `/console` on the product hostname and choose **Sign in with Agent Manager**. Check the destination before approving. Verify both permitted and denied actions. Sign out of Manager and confirm that the next protected request loses access.

## Operate and recover

The product keeps a `manager-auth.required` marker in the same directory. Preserve it when rotating the secret. If the profile is missing or Manager cannot validate a session, restore the profile or connection. A managed outage must not switch the installation back to local login.

To return to unmanaged operation, stop the service, revoke its application grants and remove the registration in Manager. Validate local recovery access and invalidate prior sessions. Remove both private profile and marker under host administration, restore local login settings and verify locally before enabling access.

## Select console roles from Manager

For a Manager application with a role catalog, set each principal's `role` in `manager-auth.json`. For example, map the same immutable subject with role `viewer` to a personal viewer account and with role `operator` to a separate operator account. Each account must be unique. Check its actual Gateway permissions before assigning the role in Manager. The matching subject and role are required on every protected request.

## Require Manager authorization on the agent listener

Enable this separately from console sign-in. Configure the mutual TLS listener with `GATEWAY_TLS_CONFIG`. Register the agent or service and its leaf certificate fingerprint with Manager as described in Manager's `docs/managed-authorization.md`. The registered team must match the console profile. Stop Gateway and create the empty marker in the private directory containing the operator database.

```bash
install -m 600 /dev/null "$(dirname "$GATEWAY_OPERATOR_DB")/manager-workloads.required"
```

Restart Gateway. Request keys through `POST /v1/workload/keys` with the client's certificate. Only named routes approved by both Manager and Gateway can be granted. Local denials, quotas, approvals and purchase restrictions remain in force. Browser automation and issuing keys with an administrative bearer credential are unavailable in this mode. Enrollment alone does not grant route access.

Keep the marker during upgrades. Missing console configuration or mutual TLS prevents startup with this marker. A Manager outage denies workload requests. Revoking an identity in Manager invalidates its keys on the next check, including after re-registration. Revoke the certificate locally during offboarding as well. To restore standalone operation, stop Gateway, revoke registrations, review the local agent policy and remove the workload marker along with the managed console configuration.
