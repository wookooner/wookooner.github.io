---
title: "IoAllocateMdl"
ko: "MDL 기술자 할당"
kind: "function"
aliases: []
summary: "지정한 버퍼 범위를 기술할 MDL을 할당하고 필요한 경우 IRP에 연결한다."
defined_in: "Windows 메모리 기술자"
related: ["[[MDL]]"]
status: "draft"
---

## 어떻게 쓰이나

지정한 버퍼 범위를 기술할 MDL을 할당하고 필요한 경우 IRP에 연결한다.

## 헷갈리는 점

기술자를 할당한 사실만으로 해당 버퍼의 페이지가 잠긴 것은 아니다.

## 확인 방법

수집 문헌 102번(「Breaking Boundaries: Investigating Vulnerable Drivers and Mitigating Risks」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).
