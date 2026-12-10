/*!
@header ed.h
@brief DTAIDistance.ed : Euclidean Distance

@author Wannes Meert
@copyright Copyright © 2020 Wannes Meert. Apache License, Version 2.0, see LICENSE for details.
*/

#ifndef ed_h
#define ed_h

#include <stdio.h>
#include <math.h>
#include <float.h>

#include "dd_globals.h"


#define SEDIST(x, y) ((x - y) * (x - y))

static inline seq_t sedist_scaled(seq_t x, seq_t y, seq_t inv_scale) {
    seq_t d = x - y;
    if (inv_scale != 1.0) {
        d *= inv_scale;
    }
    return d * d;
}
#define SEDIST_SCALED(x, y, inv_scale) sedist_scaled((x), (y), (inv_scale))

/*
 Return a positive scale for the coordinate differences of two series.
 The scale is 1 when the raw squared costs cannot overflow.  Otherwise it
 is the largest coordinate range, so all normalised differences are in [-1, 1].

 status: 0 = finite input, 1 = NaN present, 2 = infinite input/range.
*/
seq_t ed_scale_ndim(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2, int ndim,
                    idx_t max_steps, int *status);


seq_t euclidean_distance(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2);
seq_t euclidean_distance_euclidean(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2);
seq_t euclidean_distance_ndim(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2, int ndim);
seq_t euclidean_distance_ndim_euclidean(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2, int ndim);

seq_t euclidean_distance_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                seq_t inv_scale);
seq_t euclidean_distance_euclidean_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                          seq_t inv_scale);
seq_t euclidean_distance_ndim_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                     int ndim, seq_t inv_scale);
seq_t euclidean_distance_ndim_euclidean_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                               int ndim, seq_t inv_scale);

#endif /* ed_h */
