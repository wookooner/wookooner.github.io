---
title: "ExGetPreviousMode"
ko: "현재 스레드의 이전 모드 조회"
kind: "function"
aliases: []
summary: "호출한 스레드의 이전 프로세서 모드를 반환하는 커널 루틴이다."
defined_in: "Windows 커널 스레드 서비스"
related: ["[[PreviousMode]]"]
status: "draft"
---

## 어떻게 쓰이나

호출한 스레드의 이전 프로세서 모드를 반환하는 커널 루틴이다.

## 헷갈리는 점

IRP에 저장된 요청자의 모드를 매개변수로 받아 검사하는 함수가 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).
