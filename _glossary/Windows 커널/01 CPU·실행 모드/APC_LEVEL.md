---
title: "APC_LEVEL"
ko: "APC 실행 수준"
kind: "constant"
aliases: []
summary: "PASSIVE_LEVEL보다 높고 DISPATCH_LEVEL보다 낮은 소프트웨어 IRQL이다."
defined_in: "Windows 인터럽트 요청 수준"
related: ["[[IRQL]]"]
status: "draft"
---

## 어떻게 쓰이나

PASSIVE_LEVEL보다 높고 DISPATCH_LEVEL보다 낮은 소프트웨어 IRQL이다.

## 헷갈리는 점

APC 실행 수준과 특정 스레드의 APC 사용 가능 여부는 같은 속성이 아니다.

## 확인 방법

수집 문헌 111번(「Exploit Development: No Code Execution? No Problem! Living The Age of VBS, HVCI, and Kernel CFG」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/introduction-to-dpcs).
