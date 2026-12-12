"""Header animation and cursor particles."""
import streamlit as st

CSS = """<style>
.block-container{padding-top:3rem}
.tv-name{font-size:2.6rem;font-weight:800;line-height:1.2;background:linear-gradient(100deg,#FFA828 35%,#FFF1C9 50%,#FFA828 65%);
 background-size:250% 100%;-webkit-background-clip:text;background-clip:text;color:transparent;animation:tv 5s linear infinite}
.tv-sub{color:#9A9AA5;margin:0 0 .8rem}
@keyframes tv{from{background-position:100% 0}to{background-position:-50% 0}}
[class*="st-key-row"] button{justify-content:flex-start;text-align:left;min-height:2.2rem}
@media (prefers-reduced-motion:reduce){.tv-name{animation:none}}
</style>
<div class="tv-name">TraceVortex</div><p class="tv-sub">Suspicious Log Analyzer</p>"""

JS = """<script>
(() => {
  if (window.tvParticles || matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  window.tvParticles = true;
  const c = document.createElement('canvas'), x = c.getContext('2d'), p = [];
  c.style.cssText = 'position:fixed;inset:0;pointer-events:none;z-index:999999';
  document.body.appendChild(c);
  const size = () => { c.width = innerWidth; c.height = innerHeight; };
  size(); addEventListener('resize', size);
  const add = (px, py, life, vy) => p.push({x: px, y: py, vy, life, max: life, t: Math.random() < .5 ? '0' : '1'});
  let last = 0;
  addEventListener('mousemove', e => {
    if (e.timeStamp - last < 40 || p.length > 90) return;
    last = e.timeStamp;
    for (let i = 0; i < 2; i++) add(e.clientX + (Math.random() - .5) * 70, e.clientY + (Math.random() - .5) * 70, 55, .5);
  });
  // a few faint digits drifting in the side margins
  setInterval(() => { if (!document.hidden && p.length < 60)
    add(Math.random() < .5 ? Math.random() * 60 : innerWidth - Math.random() * 90, Math.random() * innerHeight, 220, .25); }, 250);
  (function draw() {
    x.clearRect(0, 0, c.width, c.height); x.font = '12px monospace';
    for (let i = p.length - 1; i >= 0; i--) {
      const d = p[i]; d.y += d.vy;
      if (--d.life <= 0) { p.splice(i, 1); continue; }
      x.fillStyle = `rgba(255,168,40,${.45 * Math.sin(Math.PI * d.life / d.max)})`;
      x.fillText(d.t, d.x, d.y);
    }
    requestAnimationFrame(draw);
  })();
})();
</script>"""

def header():
    st.markdown(CSS, unsafe_allow_html=True)
    st.html(JS, unsafe_allow_javascript=True)
