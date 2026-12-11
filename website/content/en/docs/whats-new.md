---
title: "What's New"
linkTitle: "What's New"
weight: 20
description: >
  Discover the latest features and improvements in CAP Operator
---

### Recent updates

{{% cardpane %}}
  {{% card header="Subscription Payload for All Operations" %}}
  The `CAPOP_SUBSCRIPTION_PAYLOAD` environment variable is now injected into tenant operation jobs for **all** operations (`provisioning`, `deprovisioning`, and `upgrade`) and all step types, including custom tenant operations — previously it was only set during provisioning. Custom job containers can now read the resolved subscription request payload regardless of the operation. See the [CAPTenantOperation resource](../usage/resources/captenantoperation) reference.
  {{% /card %}}
  {{% card header="Subscription Limit" %}}
  CAP Operator now supports limiting the number of active subscriptions per application via `CAPApplication.spec.maxSubscriptions`. Provisioning requests that would exceed the limit are rejected. Learn more about the [Subscription Limit](../usage/resources/subscriptionprovider#subscription-limit).
  {{% /card %}}
  {{% card header="v1alpha2 API Version" %}}
  CAP Operator now uses `v1alpha2` as the default API version (from release `0.37.0`). The new version removes the deprecated `globalAccountId` and `domains` fields from `CAPApplication`. See the [CAPApplication resource](../usage/resources/capapplication) reference for the updated spec.
  {{% /card %}}
  {{% card header="Subscription Resource" %}}
  The new `Subscription` resource represents an active consumer subscription to a CAP application. The related `SubscriptionProvider` resource is automatically maintained by the controller to cache subscription credentials and pre-computed dependency information for efficient handling of subscription requests. Learn more about the [Subscription](../usage/resources/subscription) and [SubscriptionProvider](../usage/resources/subscriptionprovider) resources.
  {{% /card %}}
{{% /cardpane %}}


### Previous updates

{{% cardpane %}}
  {{% card header="Rollout on Credential Update" %}}
  CAP Operator now triggers a rollout of relevant workloads when credentials (service bindings) are updated. Learn more about [Rollout on Credential Update](../usage/rollout-on-credential-update).
  {{% /card %}}
  {{% card header="Omit Provider" %}}
  As of version 0.31.0, the provider section in `CAPApplication` is deprecated and can be omitted entirely, even for multi-tenant applications. Omitting it also skips the creation of a provider tenant.
  {{% /card %}}
  {{% card header="Subscription - getDependencies" %}}
  The subscription server now supports the `getDependencies` callback, enabling CAP applications to return dependencies during tenant subscription. Learn more about [getDependencies support](../usage/tenant-provisioning/#get-dependencies).
  {{% /card %}}
{{% /cardpane %}}

{{% cardpane %}}
  {{% card header="Service Exposure" %}}
  CAP Operator now allows any deployment workload to be exposed as a service. Learn more about [Service Exposure](../usage/service-exposure).
  {{% /card %}}
  {{% card header="Domain Management" %}}
  CAP Operator now includes enhanced domain management features. Learn more about [Domain Management](../usage/domain-management).
  {{% /card %}}
  {{% card header="Services-Only Applications" %}}
  CAP Operator now supports `Services Only` applications that are tenant-agnostic. Learn more about [Services-Only Applications](../usage/service-exposure/#deploying-services-only-applications).
  {{% /card %}}
{{% /cardpane %}}


