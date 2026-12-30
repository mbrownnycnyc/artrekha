import yaml from "js-yaml";
import type { ApprovedL4Endpoint, CanonicalAsset, ScopePolicy } from "../types.js";

export interface K8sNetworkPolicyManifest {
  apiVersion: "networking.k8s.io/v1";
  kind: "NetworkPolicy";
  metadata: {
    name: string;
    namespace: string;
    labels: Record<string, string>;
    annotations: Record<string, string>;
  };
  spec: {
    podSelector: {
      matchLabels: Record<string, string>;
    };
    policyTypes: ["Ingress", "Egress"];
    ingress: unknown[];
    egress: Array<{
      to: Array<Record<string, unknown>>;
      ports: Array<{ protocol: "TCP" | "UDP"; port: number }>;
    }>;
  };
}

export function buildK8sNetworkPolicyObject(
  scope: ScopePolicy,
  endpoints: ApprovedL4Endpoint[],
  namespace = "artrekha-system"
): K8sNetworkPolicyManifest {
  const egressRules: K8sNetworkPolicyManifest["spec"]["egress"] = [
    {
      to: [
        {
          namespaceSelector: {
            matchLabels: { "kubernetes.io/metadata.name": "kube-system" }
          },
          podSelector: {
            matchLabels: { "k8s-app": "kube-dns" }
          }
        }
      ],
      ports: [
        { protocol: "UDP", port: 53 },
        { protocol: "TCP", port: 53 }
      ]
    },
    {
      to: [
        {
          podSelector: {
            matchLabels: {
              "app.kubernetes.io/part-of": "artrekha",
              "app.kubernetes.io/component": "research-broker"
            }
          }
        }
      ],
      ports: [{ protocol: "TCP", port: 8791 }]
    }
  ];

  // Group approved ports per /32 IP block
  const byIp = new Map<string, Set<string>>();
  for (const ep of endpoints) {
    let set = byIp.get(ep.ip);
    if (!set) {
      set = new Set<string>();
      byIp.set(ep.ip, set);
    }
    set.add(`${ep.proto.toUpperCase()}:${ep.port}`);
  }

  for (const [ip, portSet] of byIp.entries()) {
    const ports = Array.from(portSet).map((entry) => {
      const [proto, portStr] = entry.split(":");
      return {
        protocol: (proto === "UDP" ? "UDP" : "TCP") as "TCP" | "UDP",
        port: Number(portStr)
      };
    });
    egressRules.push({
      to: [
        {
          ipBlock: {
            cidr: `${ip}/32`,
            except: []
          }
        }
      ],
      ports
    });
  }

  return {
    apiVersion: "networking.k8s.io/v1",
    kind: "NetworkPolicy",
    metadata: {
      name: "artrekha-sandbox-egress",
      namespace,
      labels: {
        "app.kubernetes.io/part-of": "artrekha",
        "app.kubernetes.io/managed-by": "artrekha-control-plane"
      },
      annotations: {
        "artrekha.io/engagement-id": scope.engagement_id,
        "artrekha.io/approved-l4-count": String(endpoints.length)
      }
    },
    spec: {
      podSelector: {
        matchLabels: {
          "app.kubernetes.io/part-of": "artrekha",
          "app.kubernetes.io/component": "sandbox-workload"
        }
      },
      policyTypes: ["Ingress", "Egress"],
      ingress: [],
      egress: egressRules
    }
  };
}

export function renderK8sNetworkPolicy(
  scope: ScopePolicy,
  endpoints: ApprovedL4Endpoint[],
  namespace = "artrekha-system"
): string {
  const obj = buildK8sNetworkPolicyObject(scope, endpoints, namespace);
  return yaml.dump(obj, { lineWidth: 100, noRefs: true });
}

export function renderCiliumNetworkPolicy(
  scope: ScopePolicy,
  endpoints: ApprovedL4Endpoint[],
  assets: CanonicalAsset[],
  namespace = "artrekha-system"
): string {
  const approvedDomains = new Set<string>();
  for (const asset of assets) {
    const admitted =
      asset.finalStatus === "ELIGIBLE" ||
      (asset.finalStatus === "WARN_NEEDS_REVIEW" && asset.warnAcknowledged);
    if (!admitted) continue;
    for (const d of asset.domains) {
      approvedDomains.add(d.toLowerCase());
    }
  }

  const fqdnMatches = Array.from(approvedDomains)
    .sort()
    .map((d) => ({ matchName: d }));

  const egress: Array<Record<string, unknown>> = [
    {
      toEndpoints: [
        {
          matchLabels: {
            "k8s:io.kubernetes.pod.namespace": "kube-system",
            "k8s:k8s-app": "kube-dns"
          }
        }
      ],
      toPorts: [
        {
          ports: [
            { port: "53", protocol: "UDP" },
            { port: "53", protocol: "TCP" }
          ],
          rules: {
            dns: fqdnMatches.length > 0 ? fqdnMatches : [{ matchPattern: "*.invalid" }]
          }
        }
      ]
    },
    {
      toEndpoints: [
        {
          matchLabels: {
            "app.kubernetes.io/part-of": "artrekha",
            "app.kubernetes.io/component": "research-broker"
          }
        }
      ],
      toPorts: [{ ports: [{ port: "8791", protocol: "TCP" }] }]
    }
  ];

  if (endpoints.length > 0) {
    const uniquePorts = Array.from(
      new Set(endpoints.map((e) => `${e.port}:${e.proto.toUpperCase()}`))
    ).map((entry) => {
      const [port, protocol] = entry.split(":");
      return { port, protocol };
    });

    egress.push({
      toCIDRSet: endpoints.map((e) => ({ cidr: `${e.ip}/32` })),
      toPorts: [{ ports: uniquePorts }]
    });

    if (fqdnMatches.length > 0) {
      egress.push({
        toFQDNs: fqdnMatches,
        toPorts: [{ ports: uniquePorts }]
      });
    }
  }

  const ciliumObj = {
    apiVersion: "cilium.io/v2",
    kind: "CiliumNetworkPolicy",
    metadata: {
      name: "artrekha-sandbox-l7-egress",
      namespace,
      labels: {
        "app.kubernetes.io/part-of": "artrekha",
        "app.kubernetes.io/managed-by": "artrekha-control-plane"
      },
      annotations: {
        "artrekha.io/engagement-id": scope.engagement_id
      }
    },
    spec: {
      endpointSelector: {
        matchLabels: {
          "app.kubernetes.io/part-of": "artrekha",
          "app.kubernetes.io/component": "sandbox-workload"
        }
      },
      ingress: [],
      egress
    }
  };

  return yaml.dump(ciliumObj, { lineWidth: 100, noRefs: true });
}
