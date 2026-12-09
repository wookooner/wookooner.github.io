---
title: "PPL"
ko: "경량 보호 프로세스"
kind: mitigation
aliases: ["Protected Process Light", "Protected Process", "PS_PROTECTION", "RunAsPPL"]
summary: "Protected Process Light. 일반 관리자 프로세스도 보호 프로세스를 마음대로 열거나 코드를 넣지 못하게 하는 보호 등급."
defined_in: "ntoskrnl.exe · _EPROCESS.Protection"
related: ["[[EPROCESS]]", "[[SYSTEM account]]", "[[BYOVD]]"]
status: draft
---

## 어떻게 쓰이나

- [[EPROCESS|_EPROCESS]]의 `Protection` 필드(`_PS_PROTECTION`: Type + Signer)에 등급이 기록된다.
- 더 낮은 등급의 프로세스는 보호 프로세스에 메모리 읽기·쓰기, 스레드 주입 권한으로 핸들을 열 수 없다(관리자·[[SYSTEM account|SYSTEM]]이라도).
- 예: `lsass.exe`를 PPL로 실행하는 설정(RunAsPPL), 백신 서비스(Antimalware 등급).

## 헷갈리는 점

- PPL은 **사용자 모드 경계**다. 커널 코드는 이 필드를 직접 바꿀 수 있어서, 커널 쓰기 권한을 가진 공격자([[BYOVD]] 등)에겐 막을 수 없다.
- Protected Process(PP)와 PPL은 다른 등급 계층이다.

## 확인 방법

- `dt nt!_EPROCESS Protection`, Process Explorer의 Protection 열
