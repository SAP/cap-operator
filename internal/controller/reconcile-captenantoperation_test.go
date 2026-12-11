/*
SPDX-FileCopyrightText: 2026 SAP SE or an SAP affiliate company and cap-operator contributors
SPDX-License-Identifier: Apache-2.0
*/

package controller

import (
	"context"
	"testing"

	"github.com/sap/cap-operator/pkg/apis/sme.sap.com/v1alpha2"
	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// findEnvVar returns the first environment variable with the given name and whether it was found.
func findEnvVar(env []corev1.EnvVar, name string) (corev1.EnvVar, bool) {
	for _, e := range env {
		if e.Name == name {
			return e, true
		}
	}
	return corev1.EnvVar{}, false
}

func TestPrepareCAPTenantOperationProvisioning(t *testing.T) {
	reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136", "ERP4SMEPREPWORKAPPPLAT-3351"},
			description:  "new captenantoperation type provisioning - prepare",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-01.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-01.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestTenantOperationInitializeStep(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - initialize current step",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-02.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-02.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestTenantOperationWithNoSteps(t *testing.T) {
	// Env set for this test to enable coverage for detailed metrics --> this has no impact on tenant operation code/test as such.
	detailedMetrics := "DETAILED_OPERATIONAL_METRICS"
	t.Setenv(detailedMetrics, "true")
	err := reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation w/o valid capapplicationversion",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-03.initial.yaml",
			},
			expectError:       true,
			expectedResources: "testdata/captenantoperation/ctop-03.expected.yaml",
		},
	)
	if err.Error() != "operation steps missing in CAPTenantOperation default.test-cap-01-provider-abcd" {
		t.Error("unexpected error")
	}
}

func TestTenantOperationStepProcessingWithoutVersion(t *testing.T) {
	err := reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - initialize current step",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-04.initial.yaml",
			},
			expectError: true,
		},
	)
	if err.Error() != "capapplicationversions.sme.sap.com \"test-cap-01-cav-v1\" not found" {
		t.Error("unexpected error")
	}
}

func TestProvisioningOperationTriggerStep(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - initialize current step",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-04.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-04.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestPrepareCAPTenantOperationUpgrade(t *testing.T) {
	reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "new captenantoperation type upgrade - prepare",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-05.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-05.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationMissingTenantOperationWorkload(t *testing.T) {
	err := reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - tenant operation step with missing TenantOperation job workload in CAV",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-no-mtx-workload.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-06.initial.yaml",
			},
			expectError: true,
		},
	)
	if err.Error() != "workload cap-backend in CAPApplicationVersion default.test-cap-01-cav-v2 has no job definition" {
		t.Errorf("unexpected error: %s", err.Error())
	}
}

func TestUpgradeOperationMultipleStepsInitiateFirstStep(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136", "ERP4SMEPREPWORKAPPPLAT-3226"},
			description:  "prepared captenantoperation - multiple steps - start custom operation",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-07.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-07.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationMultipleStepsStepCompleted(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136", "ERP4SMEPREPWORKAPPPLAT-3226"},
			description:  "prepared captenantoperation - multiple steps - custom step completed",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-08.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-08.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationMultipleStepsInitiateSubsequentStep(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - multiple steps - initiate subsequent step",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-09.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-09.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationMultipleStepsStepFailure(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - multiple steps - step failure",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-10.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-10.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationMultipleStepsFinalStepCompleted(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - multiple steps - final step completed",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-11.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-11.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationMultipleStepsStepCompletedWithDeletion(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - multiple steps - custom step completed with deletion timestamp set",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-12.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-12.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationMultipleStepsStepFailureWithDeletion(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - multiple steps - step failure with deletion timestamp set",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-13.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-13.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeOperationFailedWithDeletion(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation - failed condition - with deletion timestamp set",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multiple-tenant-ops.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-14.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-14.expected.yaml",
		},
	)
}

func TestPrepareCAPTenantOperationDeprovisioningInvalidReference(t *testing.T) {
	err := reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-invalid-tenant-op"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "new captenantoperation type deprovisioning - prepare with invalid reference",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-15.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-15.expected.yaml",
			expectError:       true,
		},
	)
	if err.Error() != "could not find CAPTenant with tenant id tenant-id-invalid" {
		t.Errorf("unexpected error: %s", err.Error())
	}
}

func TestTenantOperationDeprovisioningInitiateStep(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "prepared captenantoperation type deprovisioning - initiate step processing",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/capapplicationversion-v1.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-16.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-16.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestTenantOperationDeprovisioningTrackStep(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2136"},
			description:  "captenantoperation type deprovisioning - track step progress",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/capapplicationversion-v1.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-17.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-17.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithMTXSEnabled(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2236", "ERP4SMEPREPWORKAPPPLAT-2379", "ERP4SMEPREPWORKAPPPLAT-3226", "ERP4SMEPREPWORKAPPPLAT-3807"},
			description:  "Provisioning - With MTXS enabled",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-mtxs.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-18.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-18.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestUpgradeWithMTXSEnabled(t *testing.T) {
	reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2379", "ERP4SMEPREPWORKAPPPLAT-3226", "ERP4SMEPREPWORKAPPPLAT-3807"},
			description:  "Upgrade - With MTXS enabled",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-mtxs.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-20.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-20.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestDeprovisioningWithMTXSEnabled(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2236", "ERP4SMEPREPWORKAPPPLAT-2379", "ERP4SMEPREPWORKAPPPLAT-3226", "ERP4SMEPREPWORKAPPPLAT-3807"},
			description:  "Deprovisioning - With MTXS enabled",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/capapplicationversion-v1-mtxs.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-19.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-19.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithMTXSEnabledAndCustomCommand(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{
				"ERP4SMEPREPWORKAPPPLAT-2747", // Custom command for Tenant Operation
				"ERP4SMEPREPWORKAPPPLAT-2885", // Annotations for Tenant Operation
				"ERP4SMEPREPWORKAPPPLAT-3807", // MTXS is made default
			},
			description: "Provisioning - With MTXS enabled and custom command",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-mtxs-custom-cmd.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-24.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-24.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithResources(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2237"},
			description:  "Provisioning - With Resources",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-resources.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-21.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-21.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithSecurityContext(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2573"},
			description:  "Provisioning - With securityContext for Container",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-security-context.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-22.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-22.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithPodSecurityContext(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2573"},
			description:  "Provisioning - With securityContext for Pod",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-pod-security-context.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-23.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-23.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithPodLifecycle(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"#488"},
			description:  "Provisioning - With container lifecycle and pod terminationGracePeriodSeconds",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-pod-lifecycle.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-27.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-27.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithAnnotations(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-2885"},
			description:  "Provisioning - With annotations",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-annotations.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-25.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-25.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestMultiXSUAAWithAnnotation(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-3773"},
			description:  "prepared captenantoperation - tenant operation with multiple xsuaa usage",
			initialResources: []string{
				"testdata/common/capapplication-multi-xsuaa.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v2-multi-xsuaa.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-26.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-26.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithSchedulingConfig(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-3294"}, // More workload configuration enhancements
			description:  "Provisioning - With scheduling config",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-scheduling.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-scheduling.initial.yaml", // The config in there might not make sense in the real world!
			},
			expectedResources: "testdata/captenantoperation/ctop-scheduling.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithSchedulingConfigCustom(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-3294"}, // More workload configuration enhancements
			description:  "Provisioning - With scheduling config for CustomTenantOperation",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-scheduling-custom.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-scheduling-custom.initial.yaml", // The config in there might not make sense in the real world!
			},
			expectedResources: "testdata/captenantoperation/ctop-scheduling-custom.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithVolAndServiceAccountName(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-6370"}, // More workload configuration enhancements
			description:  "Provisioning - With volume and service account config",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-vol.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-vol.initial.yaml", // The config in there might not make sense in the real world!
			},
			expectedResources: "testdata/captenantoperation/ctop-vol.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithVolumeAndServiceAccountNameCustom(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-6370"}, // More workload configuration enhancements
			description:  "Provisioning - With volume and serviceAccountName config for CustomTenantOperation",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-vol-custom.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-vol-custom.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-vol-custom.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithInitContainers(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-7450"}, // initContainers for Tenant Operation
			description:  "Provisioning - With initContainers for TenantOperation",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-init.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-init.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-init.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithInitContainersCustom(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-7450"}, // initContainers for Custom Tenant Operation
			description:  "Provisioning - With initContainers for CustomTenantOperation",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/common/capapplicationversion-v1-init-custom.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-init-custom.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-init-custom.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestTenantOperationDeprovisioningVersionError(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			description: "prepared captenantoperation type deprovisioning - initiate step processing",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/capapplicationversion-workload-error.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-deprovisioning.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-deprovisioning.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
			},
		},
	)
}

func TestProvisioningWithNoProviderInCA(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-consumer-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-XXXX"},
			description:  "Provisioning - CA has no provider section (nil) - provider env vars must be absent from job",
			initialResources: []string{
				"testdata/common/capapplication-no-provider.yaml",
				"testdata/common/captenant-consumer-ready.yaml",
				"testdata/common/capapplicationversion-v1.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-no-provider.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-no-provider.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-consumer-abcd"}},
			},
		},
	)
}

func TestProvisioningWithEmptyProviderInCA(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-consumer-abcd"}},
		TestData{
			backlogItems: []string{"ERP4SMEPREPWORKAPPPLAT-XXXX"},
			description:  "Provisioning - CA has provider section with empty fields - provider env vars must be absent from job",
			initialResources: []string{
				"testdata/common/capapplication-empty-provider.yaml",
				"testdata/common/captenant-consumer-ready.yaml",
				"testdata/common/capapplicationversion-v1.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/ctop-no-provider.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-no-provider.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-consumer-abcd"}},
			},
		},
	)
}

func TestTenantOperationProvisioningVersionError(t *testing.T) {
	err := reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-provider-abcd"}},
		TestData{
			description: "prepared captenantoperation type provisioning - initiate step processing",
			initialResources: []string{
				"testdata/common/capapplication.yaml",
				"testdata/common/capapplicationversion-workload-error.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/common/captenant-provider-ready.yaml",
				"testdata/captenantoperation/ctop-provisioning.initial.yaml",
			},
			expectError: true,
		},
	)
	if err.Error() != "CAPApplicationVersion test-cap-01-cav-v2 is not Ready to be used in CAPTenantOperation default.test-cap-01-provider-abcd" {
		t.Errorf("unexpected error: %s", err.Error())
	}
}

// TestUpgradeResolvesSubscriptionPayload exercises the full reconcile path for a consumer upgrade
// and asserts that the resolved (non-empty) subscription request payload from the owning
// Subscription resource is injected as CAPOP_SUBSCRIPTION_PAYLOAD into the tenant operation job
// (previously the payload was only resolved/injected for provisioning).
func TestUpgradeResolvesSubscriptionPayload(t *testing.T) {
	_ = reconcileTestItem(
		context.TODO(), t,
		QueueItem{Key: ResourceCAPTenantOperation, ResourceKey: NamespacedResourceKey{Namespace: "default", Name: "test-cap-01-consumer-abcd"}},
		TestData{
			description: "Upgrade - subscription payload resolved from Subscription resource and injected into job",
			initialResources: []string{
				"testdata/common/capapplication-no-provider.yaml",
				"testdata/common/captenant-consumer-ready.yaml",
				"testdata/common/capapplicationversion-v1.yaml",
				"testdata/common/credential-secrets.yaml",
				"testdata/captenantoperation/subscription-upgrade-payload.yaml",
				"testdata/captenantoperation/ctop-upgrade-payload.initial.yaml",
			},
			expectedResources: "testdata/captenantoperation/ctop-upgrade-payload.expected.yaml",
			expectedRequeue: map[int][]NamespacedResourceKey{
				ResourceCAPTenantOperation: {{Namespace: "default", Name: "test-cap-01-consumer-abcd"}},
			},
		},
	)
}

// TestGetCTOPEnv verifies that CAPOP_SUBSCRIPTION_PAYLOAD is always injected for every tenant
// operation type and every step type (including custom tenant operations), while
// CAPOP_TENANT_MTXS_OPERATION remains specific to the built-in TenantOperation step type.
func TestGetCTOPEnv(t *testing.T) {
	const payload = `{"subscribedSubdomain":"consumer-a","eventType":"CREATE"}`

	tests := []struct {
		name                string
		operation           v1alpha2.CAPTenantOperationType
		stepType            v1alpha2.JobType
		subscriptionPayload string
		expectMtxsOperation string // empty => CAPOP_TENANT_MTXS_OPERATION must be absent
	}{
		{"provisioning tenant-operation", v1alpha2.CAPTenantOperationTypeProvisioning, v1alpha2.JobTenantOperation, payload, "subscribe"},
		{"upgrade tenant-operation", v1alpha2.CAPTenantOperationTypeUpgrade, v1alpha2.JobTenantOperation, payload, "upgrade"},
		{"deprovisioning tenant-operation", v1alpha2.CAPTenantOperationTypeDeprovisioning, v1alpha2.JobTenantOperation, payload, "unsubscribe"},
		{"provisioning custom-operation", v1alpha2.CAPTenantOperationTypeProvisioning, v1alpha2.JobCustomTenantOperation, payload, ""},
		{"upgrade custom-operation", v1alpha2.CAPTenantOperationTypeUpgrade, v1alpha2.JobCustomTenantOperation, payload, ""},
		{"deprovisioning custom-operation", v1alpha2.CAPTenantOperationTypeDeprovisioning, v1alpha2.JobCustomTenantOperation, payload, ""},
		{"empty payload still present", v1alpha2.CAPTenantOperationTypeUpgrade, v1alpha2.JobCustomTenantOperation, "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			ctop := &v1alpha2.CAPTenantOperation{
				Spec: v1alpha2.CAPTenantOperationSpec{
					Operation:               tt.operation,
					BTPTenantIdentification: v1alpha2.BTPTenantIdentification{TenantId: "tenant-id-for-consumer", SubDomain: "consumer-a"},
				},
			}
			params := &jobCreateParams{
				version:             "1.2.3",
				appName:             "test-app",
				tenantType:          TenantTypeConsumer,
				subscriptionPayload: tt.subscriptionPayload,
			}

			env := getCTOPEnv(params, ctop, tt.stepType)

			// CAPOP_SUBSCRIPTION_PAYLOAD must always be present with the resolved value.
			payloadVar, ok := findEnvVar(env, EnvCAPOpSubscriptionPayload)
			if !ok {
				t.Fatalf("expected %s to be present for %s", EnvCAPOpSubscriptionPayload, tt.name)
			}
			if payloadVar.Value != tt.subscriptionPayload {
				t.Errorf("expected %s value %q, got %q", EnvCAPOpSubscriptionPayload, tt.subscriptionPayload, payloadVar.Value)
			}

			// CAPOP_TENANT_MTXS_OPERATION is only set for the built-in TenantOperation step type.
			mtxsVar, ok := findEnvVar(env, EnvCAPOpTenantMtxsOperation)
			if tt.expectMtxsOperation == "" {
				if ok {
					t.Errorf("did not expect %s for %s, got %q", EnvCAPOpTenantMtxsOperation, tt.name, mtxsVar.Value)
				}
			} else {
				if !ok {
					t.Fatalf("expected %s to be present for %s", EnvCAPOpTenantMtxsOperation, tt.name)
				}
				if mtxsVar.Value != tt.expectMtxsOperation {
					t.Errorf("expected %s value %q, got %q", EnvCAPOpTenantMtxsOperation, tt.expectMtxsOperation, mtxsVar.Value)
				}
			}
		})
	}
}

// TestResolveSubscriptionPayload verifies that the subscription payload is resolved for all
// operations: the deprecated dummy payload only for provider-tenant provisioning, and the
// Subscription's request payload for every other case (resolving to empty when no Subscription
// is found).
func TestResolveSubscriptionPayload(t *testing.T) {
	const (
		namespace    = "default"
		guid         = "12abcde3-4f56-7f89-0edc-09876b54321a"
		realPayload  = `{"subscribedSubdomain":"consumer-a","eventType":"CREATE"}`
		providerName = "test-cap-01-provider-abcd"
		consumerName = "test-cap-01-consumer-abcd"
	)

	newCtop := func(name string, op v1alpha2.CAPTenantOperationType, withGUID bool, tenantId string) *v1alpha2.CAPTenantOperation {
		ctop := &v1alpha2.CAPTenantOperation{
			ObjectMeta: metav1.ObjectMeta{Name: name, Namespace: namespace, Labels: map[string]string{}},
			Spec: v1alpha2.CAPTenantOperationSpec{
				Operation:               op,
				BTPTenantIdentification: v1alpha2.BTPTenantIdentification{TenantId: tenantId},
			},
		}
		if withGUID {
			ctop.Labels[MetadataSubscriptionGUID] = guid
		}
		return ctop
	}

	newCros := func(tenantType string) *cros {
		return &cros{
			CAPTenant: &v1alpha2.CAPTenant{
				ObjectMeta: metav1.ObjectMeta{Labels: map[string]string{LabelTenantType: tenantType}},
			},
			CAPApplication: &v1alpha2.CAPApplication{
				ObjectMeta: metav1.ObjectMeta{Annotations: map[string]string{AnnotationGlobalAccountId: "global-account-guid"}},
			},
		}
	}

	t.Run("provider provisioning keeps deprecated dummy payload", func(t *testing.T) {
		c := getTestController(testResources{preventStart: true})
		params := &jobCreateParams{appName: "test-app", providerTenantId: "tenant-id-for-provider", providerSubaccountId: "pro-subacc-id", providerSubdomain: "my-provider"}
		if err := c.resolveSubscriptionPayload(newCtop(providerName, v1alpha2.CAPTenantOperationTypeProvisioning, false, "tenant-id-for-provider"), params, newCros(TenantTypeProvider)); err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		expected := `{"subscriptionAppName": "test-app","subscribedTenantId": "tenant-id-for-provider","subscribedSubaccountId": "pro-subacc-id","subscribedSubdomain": "my-provider","globalAccountGUID": "global-account-guid"}`
		if params.subscriptionPayload != expected {
			t.Errorf("expected dummy payload %q, got %q", expected, params.subscriptionPayload)
		}
	})

	// For every non (provider-provisioning) case the payload is resolved from the Subscription.
	for _, op := range []v1alpha2.CAPTenantOperationType{
		v1alpha2.CAPTenantOperationTypeProvisioning,
		v1alpha2.CAPTenantOperationTypeUpgrade,
		v1alpha2.CAPTenantOperationTypeDeprovisioning,
	} {
		t.Run("consumer "+string(op)+" resolves subscription payload", func(t *testing.T) {
			c := getTestController(testResources{preventStart: true})
			sub := &v1alpha2.Subscription{
				ObjectMeta: metav1.ObjectMeta{
					Name:      "test-sub",
					Namespace: namespace,
					Labels:    map[string]string{MetadataSubscriptionGUID: guid},
				},
				Spec: v1alpha2.SubscriptionSpec{SubscriptionRequestPayload: realPayload},
			}
			if err := c.crdInformerFactory.Sme().V1alpha2().Subscriptions().Informer().GetIndexer().Add(sub); err != nil {
				t.Fatalf("failed to seed subscription: %s", err)
			}
			params := &jobCreateParams{appName: "test-app"}
			if err := c.resolveSubscriptionPayload(newCtop(consumerName, op, true, "tenant-id-for-consumer"), params, newCros(TenantTypeConsumer)); err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if params.subscriptionPayload != realPayload {
				t.Errorf("expected resolved payload %q, got %q", realPayload, params.subscriptionPayload)
			}
		})
	}

	t.Run("no subscription guid resolves to empty payload", func(t *testing.T) {
		c := getTestController(testResources{preventStart: true})
		params := &jobCreateParams{appName: "test-app"}
		if err := c.resolveSubscriptionPayload(newCtop(consumerName, v1alpha2.CAPTenantOperationTypeUpgrade, false, "tenant-id-for-consumer"), params, newCros(TenantTypeConsumer)); err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		if params.subscriptionPayload != "" {
			t.Errorf("expected empty payload, got %q", params.subscriptionPayload)
		}
	})

	t.Run("provider upgrade without subscription resolves to empty payload", func(t *testing.T) {
		c := getTestController(testResources{preventStart: true})
		params := &jobCreateParams{appName: "test-app", providerTenantId: "tenant-id-for-provider"}
		if err := c.resolveSubscriptionPayload(newCtop(providerName, v1alpha2.CAPTenantOperationTypeUpgrade, false, "tenant-id-for-provider"), params, newCros(TenantTypeProvider)); err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		if params.subscriptionPayload != "" {
			t.Errorf("expected empty payload for provider upgrade, got %q", params.subscriptionPayload)
		}
	})
}
