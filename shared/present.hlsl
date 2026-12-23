// The finished picture (gamma-encoded sRGB, 1 = white, may go past both ends) to what the monitor is given:
// linear light, where 1 is 80 nits. `white` is how bright Windows shows ordinary white, in those units.
Texture2D<float4> scene : register(t0);
cbuffer Params : register(b0) {
  float white;
  float dither;
  float2 unused;
};

float4 vsMain(uint id : SV_VertexID) : SV_Position {
  float2 uv = float2((id << 1) & 2, id & 2);
  return float4(uv * float2(2, -2) + float2(-1, 1), 0, 1);
}

float3 decode(float3 c) {
  float3 a = abs(c);
  float3 l = a <= 0.04045 ? a / 12.92 : pow(max((a + 0.055) / 1.055, 0), 2.4);
  return sign(c) * l;
}

float4 psMain(float4 p : SV_Position) : SV_Target {
  float3 c = scene.Load(int3(p.xy, 0)).rgb;
  // Half a step of still noise, so that dark gradients do not show bands on an 8-bit monitor.
  float n = frac(52.9829189 * frac(dot(floor(p.xy), float2(0.06711056, 0.00583715)))) - 0.5;
  return float4(decode(c + n * dither) * white, 1);
}
