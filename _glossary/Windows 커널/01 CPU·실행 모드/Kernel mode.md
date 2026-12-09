---
title: "커널 모드 / 사용자 모드"
ko: "Kernel mode / User mode"
kind: concept
aliases: ["Kernel mode", "User mode", "커널 모드", "사용자 모드", "유저 모드", "Ring 0", "Ring 3"]
summary: "CPU 권한 단계. 커널 모드(Ring 0)는 모든 메모리·명령에 접근하고, 사용자 모드(Ring 3)는 제한된다."
related: ["[[System call]]", "[[PreviousMode]]", "[[Virtual memory]]", "[[SMEP]]"]
status: draft
---

## 어떻게 쓰이나

- Windows는 x86/x64의 4개 링 중 **Ring 0(커널 모드)** 과 **Ring 3(사용자 모드)** 두 개만 쓴다.
- 앱·서비스(`notepad.exe`, `lsass.exe` 등)는 사용자 모드, [[ntoskrnl.exe]]·드라이버(`.sys`)는 커널 모드에서 돈다.
- 사용자 모드 코드가 커널 기능을 쓰려면 [[System call|시스템 콜]]로 커널 모드에 들어가야 한다.
- 커널 주소 공간은 모든 프로세스가 공유하고, 사용자 주소 공간은 프로세스마다 따로다. → [[Virtual memory]]

## 헷갈리는 점

- **SYSTEM 권한 ≠ 커널 모드.** [[SYSTEM account|SYSTEM]]으로 도는 프로세스도 여전히 사용자 모드다. 커널 코드 실행은 그보다 한 단계 위.
- 커널 모드 코드의 버그는 전체 시스템에 영향을 준다(BSOD, 권한 상승). → [[Bug check]], [[LPE]]
- 스레드는 한 모드에 고정이 아니다. 같은 스레드가 시스템 콜 동안 커널 모드로 들어갔다 나온다. 들어오기 직전 모드가 [[PreviousMode]].
