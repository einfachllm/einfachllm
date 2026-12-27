<!-- The landing page's picture: one lit door, with the umbrella standing in it. -->
<template>
  <svg class="home-art" viewBox="0 0 1440 860" preserveAspectRatio="xMaxYMax slice" aria-hidden="true">
    <defs>
      <linearGradient id="door-fd" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stop-color="#111214" stop-opacity="0" />
        <stop offset="1" stop-color="#111214" />
      </linearGradient>
      <radialGradient id="door-g1" gradientUnits="userSpaceOnUse" cx="0" cy="0" r="1" gradientTransform="translate(1130 420) scale(560 620)">
        <stop offset="0" stop-color="#3fb4dc" stop-opacity=".62" />
        <stop offset=".35" stop-color="#1186ac" stop-opacity=".34" />
        <stop offset="1" stop-color="#111214" stop-opacity="0" />
      </radialGradient>
      <radialGradient id="door-g2" gradientUnits="userSpaceOnUse" cx="0" cy="0" r="1" gradientTransform="translate(1310 560) scale(360 460)">
        <stop offset="0" stop-color="#d6006c" stop-opacity=".6" />
        <stop offset="1" stop-color="#d6006c" stop-opacity="0" />
      </radialGradient>
      <linearGradient id="door-fl" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stop-color="#e9f9ff" />
        <stop offset=".35" stop-color="#62c5ee" stop-opacity=".75" />
        <stop offset="1" stop-color="#1186ac" stop-opacity=".08" />
      </linearGradient>
      <linearGradient id="door-dr" x1="0" y1="0" x2="1" y2="0">
        <stop offset="0" stop-color="#8fd7ef" />
        <stop offset=".05" stop-color="#205063" />
        <stop offset="1" stop-color="#15191c" />
      </linearGradient>
      <linearGradient id="door-op" x1="0" y1="0" x2="0" y2="1">
        <stop offset="0" stop-color="#ffffff" />
        <stop offset="1" stop-color="#d9f5ff" />
      </linearGradient>
    </defs>
    <rect width="1440" height="860" fill="url(#door-g1)" />
    <rect width="1440" height="860" fill="url(#door-g2)" />
    <path d="M1020 660H1240L1440 860H700Z" fill="url(#door-fl)" />
    <path d="M1008 118H1252V660H1240V130H1020V660H1008Z" fill="#bce8f7" />
    <rect x="1020" y="130" width="220" height="530" fill="url(#door-op)" />
    <path d="M1240 130L1392 74V772L1240 660Z" fill="url(#door-dr)" />
    <path d="M1262 172L1370 136V400L1262 396ZM1262 430L1370 438V712L1262 634Z" fill="none" stroke="#3a6b7e" stroke-width="2" />
    <circle cx="1374" cy="420" r="7" fill="#d49a3a" />
    <path d="M1118 656L960 760H1180L1142 656Z" fill="#0c4a5f" opacity=".22" />
    <svg x="1040" y="466" width="190" height="198" viewBox="4 6 40 40" fill="none">
      <rect x="23" y="7" width="2" height="4" rx="1" fill="#a86f18" />
      <path d="M6 27C8 17.5 14.5 12 22.2 11.2 18.2 15.2 15.8 20.5 14.8 27 11.8 25.3 8.8 25.3 6 27Z" fill="#004961" />
      <path d="M24 11C20 15 17.6 20.4 16.7 27 21 24.8 27 24.8 31.3 27 30.4 20.4 28 15 24 11Z" fill="#0088b0" />
      <path d="M42 27C40 17.5 33.5 12 25.8 11.2 29.8 15.2 32.2 20.5 33.2 27 36.2 25.3 39.2 25.3 42 27Z" fill="#006786" />
      <path d="M24 26V41A4 4 0 0 1 16 41" stroke="#a86f18" stroke-width="2.2" stroke-linecap="round" />
    </svg>
    <rect y="690" width="1440" height="171" fill="url(#door-fd)" />
  </svg>
</template>
