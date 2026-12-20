package com.ws.wsAgenticSecurityGateway.intent.setup;

import com.ws.wsAgenticSecurityGateway.intent.model.StoredLabel;

import java.util.List;
import java.util.Map;

/** For tests in other packages: a tenant's labels as the label store would hold them, built from these labels. */
public final class TenantLabelsFixture {

    private TenantLabelsFixture() {
    }

    /**
     * @param deciding the labels that decide (approved, or Stale with only their tool's wording changed)
     * @param changed  the Stale labels whose tool changed beyond wording (they decide nothing)
     */
    public static LabelStore.TenantLabels of(List<StoredLabel> deciding, List<StoredLabel> changed) {
        return new LabelStore.TenantLabels(deciding, changed, Map.of(), System.nanoTime());
    }
}
