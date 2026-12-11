---
title: "VBS"
ko: "가상화 기반 보안"
kind: mitigation
aliases: ["Virtualization-Based Security", "VTL0", "VTL1", "Secure Kernel", "securekernel.exe", "VSM"]
summary: "Virtualization-Based Security. 하이퍼바이저로 일반 커널보다 더 높은 권한의 격리 영역(VTL1)을 만들어 보안 기능을 그 안에 두는 구조."
related: ["[[HVCI]]", "[[KDP]]", "[[kCFG]]", "[[Kernel CET]]", "[[Credential Guard]]"]
status: draft
---

## 어떻게 쓰이나

- VTL0 = 일반 세계(보통의 Windows 커널과 앱), VTL1 = 보안 세계(Secure Kernel `securekernel.exe`, 격리된 사용자 모드 프로세스).
- VTL0 커널이 장악되어도 VTL1의 메모리와 기능은 건드릴 수 없다.
- VBS 위에서 도는 기능: [[HVCI]], [[KDP]], Credential Guard(`LsaIso.exe`), [[kCFG]] 강화, [[Kernel CET]].

## 헷갈리는 점

- VBS는 "틀"이고 HVCI 등은 그 위의 개별 기능이다. VBS가 켜져 있어도 HVCI는 꺼져 있을 수 있다.
- 커널 익스플로잇 연구에서는 대상 환경의 VBS/HVCI 여부가 쓸 수 있는 기법을 크게 바꾼다.

## 확인 방법

- `msinfo32`의 "가상화 기반 보안" 항목, PowerShell `Get-CimInstance -ClassName Win32_DeviceGuard -Namespace root\Microsoft\Windows\DeviceGuard`
