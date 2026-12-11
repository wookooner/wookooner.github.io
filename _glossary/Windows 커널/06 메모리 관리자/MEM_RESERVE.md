---
title: "MEM_RESERVE"
ko: "가상 주소 범위 예약"
kind: "constant"
aliases: []
summary: "주소 공간의 범위를 예약해 다른 할당이 차지하지 않도록 요청한다."
defined_in: "Windows 가상 메모리 API"
related: ["[[Memory Manager]]"]
status: "draft"
---

## 어떻게 쓰이나

주소 공간의 범위를 예약해 다른 할당이 차지하지 않도록 요청한다.

## 헷갈리는 점

예약만으로 그곳의 모든 페이지를 읽거나 쓸 수 있는 것은 아니다.

## 확인 방법

수집 문헌 136번(「Exploiting a Windows 10 PagedPool off-by-one overflow (WCTF 2018)」)에서 이 용례를 확인할 수 있다. 배경: [관련 Microsoft 문서](https://learn.microsoft.com/en-us/windows-hardware/drivers/kernel/windows-kernel-mode-memory-manager).
