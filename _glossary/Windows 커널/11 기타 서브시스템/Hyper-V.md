---
title: "Hyper-V"
ko: "Windows 하이퍼바이저"
kind: component
aliases: ["Hypervisor", "하이퍼바이저", "hvix64.exe", "hvax64.exe"]
summary: "Microsoft의 하이퍼바이저. 하드웨어 위에서 직접 돌며 호스트 Windows(루트 파티션)와 게스트 VM(자식 파티션)을 나눈다. VBS·HVCI의 기반이고, 커널 드라이버를 시험하는 VM으로도 쓴다."
defined_in: 'C:\Windows\System32\hvix64.exe (Intel), hvax64.exe (AMD). Windows 기능 ''Hyper-V''로 켠다'
related: ["[[VBS]]", "[[HVCI]]", "[[WinDbg]]", "[[Kernel debug settings]]"]
status: draft
---

## 어떻게 쓰이나

- 커널 코드를 시험할 때는 호스트 대신 Hyper-V 게스트에 테스트 드라이버를 올리고, 체크포인트로 버그체크 전 상태로 되돌린다.
- 게스트 커널 디버깅은 KDNET(네트워크)이나 가상 COM 포트로 붙는다. → [[Kernel debug settings]]

## 헷갈리는 점

- Hyper-V를 켜면 호스트 Windows도 하이퍼바이저 위의 루트 파티션으로 돈다. 그래서 다른 가상화 프로그램의 동작이나 성능에 영향을 줄 수 있다.
- [[VBS]]를 켜면 Hyper-V 기능을 따로 설치하지 않아도 하이퍼바이저가 올라온다.

## 확인 방법

- `systeminfo`의 Hyper-V 항목("하이퍼바이저가 감지되었습니다").
- `bcdedit /enum {current}`의 `hypervisorlaunchtype`.
