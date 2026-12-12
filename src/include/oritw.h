#ifndef ORITW_H
#define ORITW_H

/*
   ori_timer_wheels_t
   └── timer[shard_index]  ← engine selector (bukan level!)
   └── ori_timer_wheel_t
   ├── timer_wheel_t
   │   ├── buckets[WHEEL_SIZE]
   │   ├── current_index
   │   ├── tick_factor
   │   └── min_heap (bucket → min expiration)
   ├── sorting_queue (global order constraint)
   ├── ready_queue
   ├── global_current_tick   ← logical time
   └── initial_system_tick   ← anchor ke monotonic clock
   */

#include "oritw/schedule.h"
#include "oritw/dispatch.h"
#include "oritw/lifecycle.h"

#endif
