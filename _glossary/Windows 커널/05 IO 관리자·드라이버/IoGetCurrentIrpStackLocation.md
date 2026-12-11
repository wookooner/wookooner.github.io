---
title: "IoGetCurrentIrpStackLocation"
ko: "현재 I/O 스택 위치 조회"
kind: "function"
aliases: []
summary: "IRP에서 현재 드라이버가 처리할 I/O 스택 위치를 가리키는 포인터를 얻는다."
defined_in: "WDM I/O 관리자"
related: ["[[IRP]]"]
status: "draft"
---

## 어떻게 쓰이나

IRP에서 현재 드라이버가 처리할 I/O 스택 위치를 가리키는 포인터를 얻는다.

## 헷갈리는 점

CPU의 스레드 호출 스택을 조회하는 함수가 아니다.

## 확인 방법

수집 문헌 001번(「Windows Kernel Logic Bug Class: Access Mode Mismatch in IO Manager」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).
