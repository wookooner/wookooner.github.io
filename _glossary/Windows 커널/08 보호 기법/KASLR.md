---
title: "KASLR"
ko: "커널 주소 공간 배치 무작위화"
kind: mitigation
aliases: ["Kernel ASLR", "Kernel Address Space Layout Randomization"]
summary: "Kernel Address Space Layout Randomization. 커널과 드라이버가 올라가는 주소를 부팅마다 무작위로 바꾸는 보호 기법."
related: ["[[Info leak]]", "[[Virtual memory]]", "[[PTE]]"]
status: draft
---

## 어떻게 쓰이나

- [[ntoskrnl.exe]], 드라이버, 페이지 테이블 self-map, 풀 영역 등의 주소가 부팅마다 바뀐다.
- 공격자는 커널 코드·데이터 주소를 미리 알 수 없어서, 익스플로잇 앞에 [[Info leak|주소 누출]] 단계가 필요해진다.

## 헷갈리는 점

- 예전에는 Medium 무결성 프로세스도 `NtQuerySystemInformation`(SystemModuleInformation 등), `EnumDeviceDrivers`로 커널 주소를 얻을 수 있었다. Low·[[AppContainer]]에서는 막혀 있었고, 최근 빌드(Windows 11 24H2 등)는 일반 사용자에게도 제한한다는 보고가 있다(버전별 확인 필요).
- 로컬 커널 디버깅이나 관리자 권한이 있으면 주소를 볼 수 있다. KASLR은 "권한 없는 사용자"에 대한 장벽이다.

## 확인 방법

- WinDbg: `lm m nt` (부팅마다 시작 주소가 다름)
