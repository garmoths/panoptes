// The eye field's surface: rings of eyes struck into black metal around the coin, growing
// outward like a peacock's tail (where Hera put the hundred eyes of Argus). Everything is
// computed per pixel from a height map, so it stays sharp at any size.

export const VERTEX = `#version 300 es
in vec2 at; void main() { gl_Position = vec4(at, 0., 1.); }`

export const FRAGMENT = `#version 300 es
precision highp float;
out vec4 colour;
uniform vec2 size, coin, box, mouse;   // CSS pixels, y down
uniform float ratio, clear, count, time, front, near;
uniform int phase;                     // 0 idle, 1 scanning, 2 result
uniform vec3 tint;
uniform vec4 words;                    // the copy column: centre, half size
uniform float feather;

const float TAU = 6.2831853;
float hash(vec2 p) { vec3 q = fract(vec3(p.xyx) * .1031); q += dot(q, q.yzx + 33.33); return fract((q.x + q.y) * q.z); }

// Lids: y of the upper and lower edge at x, for an eye that is open by "o".
vec2 lids(float x, float o) {
  float arc = max(0., 1. - x * x);
  return vec2(mix(-.13, .50, o) * arc * (1. - .12 * x), mix(-.15, -.36, o) * arc);
}

// Height of the closed metal: the ball under the lids, their rims, the crease and engraved contour lines.
float relief(vec2 p, float o, float fine) {
  vec2 l = lids(p.x, o);
  float r = length(p / vec2(1.04, .66));
  float h = .42 * sqrt(max(0., 1. - r * r));
  float side = smoothstep(1.12, .8, abs(p.x));
  float up = p.y - l.x, low = l.y - p.y;
  h += side * (.12 * exp(-pow((up - .05) / .055, 2.)) + .09 * exp(-pow((low - .045) / .05, 2.)));
  h -= side * .10 * exp(-pow((up - .2 + .06 * o) / .045, 2.));
  h += fine * .012 * cos((r - 1.1) * 52.) * smoothstep(1.03, 1.1, r) * smoothstep(1.75, 1.3, r);
  return h;
}

void main() {
  vec2 px = vec2(gl_FragCoord.x, size.y * ratio - gl_FragCoord.y) / ratio;

  // Where nothing may show: behind the coin, behind the copy, the menu, past the fold.
  float show = smoothstep(clear * .62, clear * 1.12, length(px - coin)) * smoothstep(0., 190., size.y - px.y);
  vec2 away = max(abs(px - words.xy) - words.zw, 0.);
  show *= smoothstep(.06, 1., length(away) / feather) * mix(.16, 1., smoothstep(44., 150., px.y));
  if (show < .004) { colour = vec4(0., 0., 0., 1.); return; }

  // The ring and the eye in it. Rings grow by a constant ratio, so eyes keep their proportions.
  vec2 d = px - coin;
  float step_ = TAU / count * .74;
  float ring = floor(log(length(d) / clear) / step_ + .5);
  float shift = mod(ring, 2.) * .5;
  float slot = floor(atan(d.y, d.x) / TAU * count - shift + .5) + shift;
  float angle = slot / count * TAU, rad = clear * exp(ring * step_);
  vec2 dir = vec2(cos(angle), sin(angle)), c = coin + dir * rad;
  float unit = rad * TAU / count * .405;
  vec2 id = vec2(ring + 40., mod(slot + count, count));
  float rnd = hash(id), rnd2 = hash(id + 71.3);

  // Along the ring, but never upside down.
  vec2 up = dir.y > 0. ? -dir : dir;
  vec2 right = vec2(-up.y, up.x);
  vec2 p = vec2(dot(px - c, right), dot(px - c, up)) / unit;

  // How far this eye is open.
  float life = 11. + rnd * 17., t = fract(time / life + rnd2) * life;
  float o = .9 * smoothstep(0., .5, t) * smoothstep(3.6 + rnd, 3.1 + rnd, t);
  o = max(o, near * smoothstep(230., 90., length(c - mouse)));
  float reach = front - length(c - box), band = 0.;
  if (phase == 1) o = max(o, smoothstep(0., 190., reach));
  if (phase == 2) { o = max(o, 1. - smoothstep(60., 330., reach)); band = smoothstep(-60., 40., reach) * smoothstep(330., 90., reach); }
  o = .3 + .7 * o;                                                  // half asleep, never shut
  float blink = fract(time / (3.7 + rnd * 4.) + rnd2) * (3.7 + rnd * 4.);
  o *= 1. - .95 * smoothstep(.09, 0., abs(blink - .12));

  // Metal: one slow softbox crossing the wall, one fixed high on the left.
  float fine = smoothstep(20., 36., unit * ratio);              // no lines thinner than the pixels
  float e = 1.1 / unit, h = relief(p, o, fine);
  vec2 slope = vec2(relief(p + vec2(e, 0.), o, fine) - h, relief(p + vec2(0., e), o, fine) - h) / e;
  vec2 g = right * slope.x + up * slope.y;
  float grain = hash(floor(px * ratio)) - .5;
  vec3 n = normalize(vec3(-g * 1.15, 1.));
  vec2 lamp = size * vec2(.5 + .62 * sin(time * .11), .32 + .3 * cos(time * .083));
  vec3 l1 = normalize(vec3(lamp - px, 330.)), l2 = normalize(vec3(-.55, -.75, .5));
  float pool = exp(-dot(px - lamp, px - lamp) / (size.x * size.x * .075));
  float spec1 = pow(max(dot(n, normalize(l1 + vec3(0., 0., 1.))), 0.), 38.);
  float spec2 = pow(max(dot(n, normalize(l2 + vec3(0., 0., 1.))), 0.), 22.);
  float edge = clamp(length(slope) * 1.3, 0., 1.);
  float body = .016 + .08 * max(dot(n, l2), 0.) * edge + .42 * spec2 * edge
             + pool * (.03 + .14 * max(dot(n, l1), 0.) * edge + .75 * spec1 * edge);

  // The living part, between the lids.
  vec2 l = lids(p.x, o);
  float aa = 1.2 / unit, inside = smoothstep(-aa, aa, min(l.x - p.y, p.y - l.y)) * step(abs(p.x), 1.) * smoothstep(.04, .2, o);
  vec2 target = phase == 1 ? coin : mix(coin, mouse, near);
  vec2 to = target - c; to = to / (length(to) + 60.);
  vec2 iris = vec2(dot(to, right) * .34, dot(to, up) * .13 + .05);
  vec2 q = p - iris; float ir = length(q), ia = atan(q.y, q.x);
  float ball = .34 * (1. - .75 * dot(p * vec2(.95, 1.3), p * vec2(.95, 1.3)));
  float fibre = .5 + .5 * sin(ia * 23. + 3. * sin(ia * 7. + rnd * 9.));
  float disc = mix(.10, .46, smoothstep(.17, .33, ir)) * (.62 + .38 * fibre);
  disc *= smoothstep(.40, .33, ir);                                 // dark rim of the iris
  float eye = mix(max(ball, 0.), disc, smoothstep(.41 + aa, .41 - aa, ir));
  eye *= smoothstep(.155 - aa, .155 + aa, ir);                      // pupil
  eye *= .35 + .65 * smoothstep(0., .22, l.x - p.y);                // shadow of the upper lid
  eye += .95 * smoothstep(.075 + aa, .075 - aa, length(q - vec2(-.11, .12)));
  float lit = .5 + .5 * pool + .35 * near * smoothstep(260., 40., length(c - mouse));
  float v = mix(body, eye * lit, inside);

  v += .16 * band * edge;
  vec3 col = mix(vec3(v) * vec3(.965, .98, 1.), v * tint * 1.7, band);
  col *= show * 1.55;
  col += grain * .012 * show;                                       // hides banding in the darks
  colour = vec4(max(col, 0.), 1.);
}`
