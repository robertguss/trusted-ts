import {
  computePayloadBucket,
  inspectResourceCodePoint,
  invariant,
  normalizeWeight,
  renderIconGlyph,
  type GatewayState,
} from "./gateway.ts";

export function test_object_is_rejects_negative_zero_and_nan_weights(): boolean {
  const defaultW = normalizeWeight(undefined);
  const zeroW = normalizeWeight(0);
  const negZeroW = normalizeWeight(-0);
  const nanW = normalizeWeight(Number.NaN);
  const validW = normalizeWeight(250);
  return (
    defaultW.ok &&
    defaultW.weight === 1 &&
    zeroW.ok &&
    zeroW.weight === 0 &&
    !negZeroW.ok &&
    !nanW.ok &&
    validW.ok &&
    validW.weight === 250
  );
}

export function test_code_point_at_and_from_code_point_bmp_and_astral(): boolean {
  const bmp = inspectResourceCodePoint("orders-v2");
  const rocket = renderIconGlyph(0x1f680);
  const astral = inspectResourceCodePoint(`${rocket}-launch`);
  const empty = inspectResourceCodePoint("");
  const slashBad = inspectResourceCodePoint("orders/admin");
  return (
    bmp.valid &&
    !bmp.astral &&
    bmp.codePoint === 111 &&
    astral.valid &&
    astral.astral &&
    astral.codePoint === 0x1f680 &&
    renderIconGlyph(undefined) === rocket &&
    !empty.valid &&
    !slashBad.valid
  );
}

export function test_math_clz32_payload_size_buckets(): boolean {
  return (
    computePayloadBucket(undefined) === 0 &&
    computePayloadBucket(0) === 0 &&
    computePayloadBucket(1) === 1 &&
    computePayloadBucket(2) === 2 &&
    computePayloadBucket(1024) === 11 &&
    computePayloadBucket(65_536) === 17
  );
}

export function test_gateway_invariant_bounds(): boolean {
  const s0: GatewayState = {
    totalRequests: 0,
    upstreamOk: 0,
    upstreamErrors: 0,
    circuitFastFails: 0,
    lastSizeBucket: 0,
  };
  const validState: GatewayState = {
    totalRequests: 10,
    upstreamOk: 7,
    upstreamErrors: 3,
    circuitFastFails: 2,
    lastSizeBucket: 11,
  };
  const invalidState: GatewayState = {
    ...validState,
    lastSizeBucket: 33,
  };
  return invariant(s0) && invariant(validState) && !invariant(invalidState);
}
