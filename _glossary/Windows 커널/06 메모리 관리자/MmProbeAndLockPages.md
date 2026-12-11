---
title: "MmProbeAndLockPages"
ko: "MDL 대상 페이지 확인·잠금"
kind: "function"
aliases: []
summary: "요청한 접근 방식에 맞는 메모리 페이지를 확인하고 MDL을 통해 잠근다."
defined_in: "Windows 메모리 기술자"
related: ["[[MDL]]"]
status: "draft"
---

## 어떻게 쓰이나

요청한 접근 방식에 맞는 메모리 페이지를 확인하고 MDL을 통해 잠근다.

## 헷갈리는 점

MDL 구조체 자체를 할당하는 단계와 다르다.

## 확인 방법

수집 문헌 124번(「Windows Kernel Security – A Deep Dive into Two Exploits Demonstrated at Pwn2Own」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/wdm/ns-wdm-_irp).
