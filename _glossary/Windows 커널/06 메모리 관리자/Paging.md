---
title: "페이징"
ko: "Paging"
kind: concept
aliases: ["Paging", "Page table", "페이지 테이블", "PML4", "Page out", "pagefile.sys"]
summary: "가상 주소를 4KB 페이지 단위로 쪼개 페이지 테이블로 물리 주소에 연결하는 CPU 기능. 쓰지 않는 페이지는 디스크로 내보낼 수 있다."
related: ["[[PTE]]", "[[CR3]]", "[[Page fault]]", "[[Virtual memory]]"]
autolink: false
status: draft
---

## 어떻게 쓰이나

- x64 4단계: PML4 → PDPT → PD → PT → 물리 페이지. 각 단계 항목이 다음 표의 물리 주소와 권한 비트를 가진다. (일부 최신 환경은 5단계, 확인 필요)
- 큰 페이지: 2MB(PD 단계에서 끝남), 1GB(PDPT 단계).
- 메모리가 부족하면 페이지를 페이지 파일(`pagefile.sys`)로 내보내고(page out), 다시 접근하면 [[Page fault]]로 읽어 온다.

## 헷갈리는 점

- **PagedPool / 사용자 메모리는 언제든 page out 될 수 있다.** 높은 [[IRQL]]에서 접근하면 페이지 폴트를 처리할 수 없어 BSOD. → [[POOL_TYPE]]

## 확인 방법

- `!pte <가상주소>` (단계별 항목 표시), `!vtop`
