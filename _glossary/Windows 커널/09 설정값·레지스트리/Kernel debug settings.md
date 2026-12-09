---
title: "커널 디버깅 설정"
ko: "Kernel debug settings"
kind: setting
aliases: ["Kernel debug settings", "KDNET", "bcdedit /debug", "bcdedit /dbgsettings", "커널 디버깅", "Local kernel debugging"]
summary: "다른 PC(호스트)의 WinDbg로 대상 PC 커널을 디버깅하기 위한 부팅 설정. 보통 네트워크(KDNET)로 연결한다."
defined_in: "BCD 부팅 설정 (bcdedit)"
related: ["[[WinDbg]]", "[[testsigning]]", "[[Secure Boot]]", "[[PatchGuard]]"]
status: draft
---

## 어떻게 쓰이나

- 대상(VM) 쪽, 관리자 권한: `bcdedit /debug on` → `bcdedit /dbgsettings net hostip:<호스트IP> port:50000` → 출력된 **key**를 기록 → 재부팅.
- 호스트 쪽: WinDbg → Attach to kernel → Net, 같은 포트와 key 입력.
- VM이면 직렬 포트(이름 있는 파이프) 방식도 가능: `bcdedit /dbgsettings serial debugport:1 baudrate:115200`.
- 같은 PC 안에서 읽기 위주로 보는 로컬 커널 디버깅: `bcdedit /debug on` 후 관리자 WinDbg에서 Local 연결.

## 헷갈리는 점

- 출력된 key는 디버그 연결 비밀번호 같은 값이다. 연구 기록·스크린샷에 남기지 않는다.
- 디버깅을 켜고 부팅하면 [[PatchGuard]]가 꺼진다. 실제 환경과 동작이 다를 수 있다.
- [[Secure Boot]]가 켜져 있으면 설정할 수 없다.

## 확인 방법

- `bcdedit /dbgsettings` (현재 설정 보기)
