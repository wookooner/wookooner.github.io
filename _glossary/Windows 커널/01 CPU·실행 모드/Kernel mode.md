---
title: "커널 모드 / 사용자 모드"
ko: "Kernel mode / User mode"
kind: concept
aliases: ["Kernel mode", "User mode", "커널 모드", "사용자 모드", "유저 모드", "Ring 0", "Ring 3"]
summary: "Windows가 운영체제 코드와 앱을 격리하는 CPU 권한 단계. 커널 모드는 특권 명령과 커널 주소 공간을 사용할 수 있지만 하드웨어·하이퍼바이저·보호 기법의 제약은 남는다."
related: ["[[System call]]", "[[PreviousMode]]", "[[Virtual memory]]", "[[SMEP]]"]
status: draft
---

## 어떻게 쓰이나

- 일반적인 Windows x86/x64 운영체제 코드는 **Ring 0(커널 모드)** 과 **Ring 3(사용자 모드)** 를 사용하고 Ring 1·2는 사용하지 않는다. 하이퍼바이저와 가상화 기반 보안은 이 링 구분 바깥의 추가 실행 계층을 사용할 수 있다.
- 앱·서비스(`notepad.exe`, `lsass.exe` 등)는 사용자 모드, [[ntoskrnl.exe]]·드라이버(`.sys`)는 커널 모드에서 돈다.
- 사용자 모드 코드가 커널 기능을 쓰려면 [[System call|시스템 콜]]로 커널 모드에 들어가야 한다.
- 사용자 주소 공간은 프로세스마다 분리되고, 커널 가상 주소 영역의 상당 부분은 공통 커널 매핑을 사용한다. 다만 [[KVA Shadow]] 같은 완화 기법은 사용자 모드 실행 중 커널 매핑을 분리할 수 있다. → [[Virtual memory]]

## 헷갈리는 점

- **SYSTEM 권한 ≠ 커널 모드.** [[SYSTEM account|SYSTEM]]으로 도는 프로세스도 여전히 사용자 모드다. 커널 코드 실행은 그보다 한 단계 위.
- 커널 모드 코드의 버그는 전체 시스템에 영향을 준다(BSOD, 권한 상승). → [[Bug check]], [[LPE]]
- 스레드는 한 모드에 고정이 아니다. 같은 스레드가 시스템 콜 동안 커널 모드로 들어갔다 나온다. 들어오기 직전 모드가 [[PreviousMode]].
