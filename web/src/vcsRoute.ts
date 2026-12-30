// What the header rev pill needs. Routing for Fleet > Changes lives in route.ts (#/fleet/changes/<sha>).
export interface VcsSummary { available: boolean; shortHead: string | null; dirty: number; unapproved: boolean }
