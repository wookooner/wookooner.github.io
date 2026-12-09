---
title: "ETW"
ko: "Windows 이벤트 추적"
kind: framework
aliases: ["Event Tracing for Windows", "EtwTi", "Threat-Intelligence provider", "EtwEventWrite"]
summary: "Event Tracing for Windows. 커널과 앱이 이벤트를 빠르게 기록하는 Windows 기본 추적 장치. 보안 제품의 핵심 정보원이다."
defined_in: "ntoskrnl.exe + ntdll.dll (Etw*)"
related: ["[[PPL]]", "[[Kernel callbacks]]", "[[BYOVD]]"]
status: draft
---

## 어떻게 쓰이나

- 구성: Provider(이벤트를 내는 쪽) → Session(모으는 버퍼) → Consumer(읽는 쪽).
- EtwTi(Microsoft-Windows-Threat-Intelligence) Provider는 원격 메모리 할당·쓰기, APC 주입 같은 의심 동작을 커널에서 기록한다. 보호 프로세스([[PPL]], Antimalware 등급)만 구독할 수 있다.
- 도구: `logman`, Windows Performance Recorder(WPR), `tracelog`.

## 헷갈리는 점

- 공격자는 사용자 모드 `EtwEventWrite`를 패치하거나, 커널 쓰기로 Provider를 꺼서 EDR 시야를 가린다. 그래서 커널 측 Provider(EtwTi)가 더 중요하다.
- DbgPrint 같은 디버그 출력과 다르다. ETW는 운영 중 상시 기록용이다.

## 확인 방법

- 명령: `logman query providers`, `logman query -ets`
