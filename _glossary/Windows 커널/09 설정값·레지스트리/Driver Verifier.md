---
title: "Driver Verifier"
ko: "드라이버 검증 도구"
kind: tool
aliases: ["verifier.exe", "Special Pool", "드라이버 검증 도구"]
summary: "드라이버의 잘못된 동작(메모리 오염, IRQL 위반, 잘못된 IRP 처리 등)을 커널이 적극적으로 잡아내게 하는 Windows 내장 검사 도구."
defined_in: "C:\\Windows\\System32\\verifier.exe + 커널 내장 기능"
related: ["[[Pool overflow]]", "[[Bug check codes]]", "[[IRQL]]", "[[POOL_HEADER]]"]
status: draft
---

## 어떻게 쓰이나

- 실행: `verifier` (GUI) 또는 `verifier /standard /driver mydrv.sys` → 재부팅. 상태: `verifier /query`. 끄기: `verifier /reset` → 재부팅.
- 주요 검사: Special Pool(할당 끝을 접근 불가 페이지에 붙여 [[Pool overflow]]를 그 자리에서 잡음), Pool Tracking(누수), IRQL Checking, I/O Verification, Deadlock Detection.
- 위반을 찾으면 `DRIVER_VERIFIER_DETECTED_VIOLATION`(0xC4) 등으로 멈춘다. → [[Bug check codes]]
- 퍼징·취약점 재현 시 켜 두면 메모리 버그가 늦게 터지지 않고 원인 지점에서 바로 잡힌다.

## 헷갈리는 점

- 부팅 드라이버에 켜면 부팅이 반복해서 실패할 수 있다. 안전 모드에서 `verifier /reset`. VM에서 쓰는 것이 좋다.
- 느려진다. 성능 측정 중에는 끈다.

## 확인 방법

- WinDbg: `!verifier`
