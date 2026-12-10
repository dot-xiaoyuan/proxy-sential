/** 深澜软件（SRUN）官方白色透明标识，用于深色品牌背景 */
export function SrunBrandMark({ className = 'srun-brand-mark' }: { className?: string }) {
  return (
    <div className={className}>
      <img
        alt="深澜软件"
        className="srun-brand-logo-img"
        decoding="async"
        height={200}
        src="/srun-logo-light.png"
        width={686}
      />
    </div>
  )
}

/** 登录页左侧品牌区的深澜波纹与校园网拓扑矢量底图 */
export function SrunNetworkBackdrop({ className = 'login-brand-backdrop' }: { className?: string }) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      viewBox="0 0 960 1080"
      fill="none"
      preserveAspectRatio="xMidYMid slice"
      xmlns="http://www.w3.org/2000/svg"
    >
      <defs>
        <pattern id="srun-login-grid" width="64" height="64" patternUnits="userSpaceOnUse">
          <path d="M64 0H0V64" stroke="#93c5fd" strokeOpacity="0.07" strokeWidth="1" />
        </pattern>
        <linearGradient id="srun-wave-primary" x1="0" y1="760" x2="960" y2="340" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#60a5fa" stopOpacity="0.04" />
          <stop offset="45%" stopColor="#38bdf8" stopOpacity="0.22" />
          <stop offset="100%" stopColor="#93c5fd" stopOpacity="0.06" />
        </linearGradient>
        <linearGradient id="srun-wave-stroke" x1="40" y1="880" x2="920" y2="260" gradientUnits="userSpaceOnUse">
          <stop offset="0%" stopColor="#60a5fa" stopOpacity="0.1" />
          <stop offset="50%" stopColor="#7dd3fc" stopOpacity="0.45" />
          <stop offset="100%" stopColor="#bae6fd" stopOpacity="0.12" />
        </linearGradient>
        <radialGradient id="srun-core-glow" cx="0.72" cy="0.34" r="0.52">
          <stop offset="0%" stopColor="#2563eb" stopOpacity="0.32" />
          <stop offset="60%" stopColor="#1e40af" stopOpacity="0.1" />
          <stop offset="100%" stopColor="#0b1f44" stopOpacity="0" />
        </radialGradient>
      </defs>

      {/* 精密底格与深海蓝径向光场 */}
      <rect width="960" height="1080" fill="url(#srun-login-grid)" />
      <rect width="960" height="1080" fill="url(#srun-core-glow)" />

      {/* 同心监测弧线 */}
      <g stroke="#93c5fd" strokeOpacity="0.12" strokeWidth="1">
        <circle cx="728" cy="316" r="150" />
        <circle cx="728" cy="316" r="238" strokeDasharray="3 8" />
        <circle cx="728" cy="316" r="340" strokeOpacity="0.07" />
      </g>

      {/* 深澜分层波带：低掠标题下方，向右上监测焦点汇聚 */}
      <path
        d="M-60 930C155 882 325 780 515 732C685 690 800 548 1020 462V564C815 628 690 762 520 804C340 848 175 948 -60 1004V930Z"
        fill="url(#srun-wave-primary)"
      />
      <g stroke="url(#srun-wave-stroke)" strokeWidth="1.25">
        <path d="M-40 904C175 856 345 756 530 710C700 668 815 528 1010 438" />
        <path d="M-40 952C185 906 355 810 542 764C712 722 825 582 1010 498" strokeOpacity="0.65" />
        <path d="M-40 1000C195 954 365 862 554 818C724 776 838 638 1010 560" strokeOpacity="0.38" />
        <path d="M-40 1048C205 1002 375 914 566 870C736 828 848 694 1010 622" strokeOpacity="0.22" />
      </g>

      {/* 网关拓扑折线与监测锚点 */}
      <g stroke="#bae6fd" strokeOpacity="0.24" strokeWidth="1">
        <path d="M250 832L410 756L542 710L648 560L728 316L854 244" />
        <path d="M410 756L542 764L648 560L798 528" />
        <path d="M542 710L594 428L728 316" strokeDasharray="2 6" />
      </g>
      <g>
        <circle cx="250" cy="832" r="3.5" fill="#93c5fd" fillOpacity="0.58" />
        <circle cx="410" cy="756" r="4" fill="#7dd3fc" fillOpacity="0.7" />
        <circle cx="542" cy="710" r="4.8" fill="#bae6fd" fillOpacity="0.88" />
        <circle cx="648" cy="560" r="4" fill="#7dd3fc" fillOpacity="0.72" />
        <circle cx="594" cy="428" r="3" fill="#93c5fd" fillOpacity="0.55" />
        <circle cx="798" cy="528" r="3.5" fill="#93c5fd" fillOpacity="0.55" />
        <circle cx="854" cy="244" r="3.5" fill="#bae6fd" fillOpacity="0.65" />
        {/* 主网关核心节点 */}
        <circle cx="728" cy="316" r="16" stroke="#38bdf8" strokeOpacity="0.4" strokeWidth="1.5" />
        <circle cx="728" cy="316" r="5.5" fill="#38bdf8" />
      </g>
    </svg>
  )
}
