//
//  ed.c
//  DTAIDistanceC
//
//  Created by Wannes Meert on 13/07/2020.
//  Copyright © 2020 Wannes Meert. All rights reserved.
//

#include "dd_ed.h"


seq_t ed_scale_ndim(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2, int ndim,
                    idx_t max_steps, int *status) {
    *status = 0;
    if (l1 <= 0 || l2 <= 0 || ndim <= 0) {
        return 1.0;
    }
    seq_t max_range = 0;
    for (int dim=0; dim<ndim; dim++) {
        seq_t minv = INFINITY;
        seq_t maxv = -INFINITY;
        for (idx_t i=0; i<l1; i++) {
            seq_t v = s1[i*ndim + dim];
            if (isnan(v)) { *status = 1; return 1.0; }
            if (isinf(v)) { *status = 2; return 1.0; }
            if (v < minv) minv = v;
            if (v > maxv) maxv = v;
        }
        for (idx_t i=0; i<l2; i++) {
            seq_t v = s2[i*ndim + dim];
            if (isnan(v)) { *status = 1; return 1.0; }
            if (isinf(v)) { *status = 2; return 1.0; }
            if (v < minv) minv = v;
            if (v > maxv) maxv = v;
        }
        seq_t range = maxv - minv;
        if (!isfinite(range)) { *status = 2; return 1.0; }
        if (range > max_range) max_range = range;
    }
    if (!(max_range > 0)) {
        return 1.0;
    }
    /*
     A path contains at most l1 + l2 - 1 local costs.  Each local cost is
     bounded by ndim * max_range^2.  Use a factor two safety margin so the
     subsequent additions of penalties and a small pruning bound cannot
     overflow either.
    */
    seq_t denom = (seq_t)MAX((idx_t)1, max_steps) * (seq_t)MAX(1, ndim);
    seq_t safe_range = sqrt(DBL_MAX / denom) * 0.5;
    seq_t safe_small_range = sqrt(DBL_MIN) * 0.5;
    if (max_range <= safe_range && max_range >= safe_small_range) {
        return 1.0;
    }
    return max_range;
}




/*!
Euclidean distance between two sequences of values, can differ in length.

If the two series differ in length, compare the last element of the shortest series
to the remaining elements in the longer series. This is compatible with Euclidean
distance being used as an upper bound for DTW.

@param s1 : Sequence of numbers.
@param s2 : Sequence of numbers.
@return Euclidean distance
*/
seq_t euclidean_distance(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2) {
    int status = 0;
    seq_t scale = ed_scale_ndim(s1, l1, s2, l2, 1, l1 + l2 + 1, &status);
    if (status == 1) return NAN;
    if (status == 2) return INFINITY;
    seq_t inv_scale = scale == 1.0 ? 1.0 : 1.0 / scale;
    idx_t n = MIN(l1, l2);
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        ub += SEDIST_SCALED(s1[i], s2[i], inv_scale);
    }
    // If the two series differ in length, compare the last element of the shortest series
    // to the remaining elements in the longer series
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            ub += SEDIST_SCALED(s1[i], s2[n-1], inv_scale);
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            ub += SEDIST_SCALED(s1[n-1], s2[i], inv_scale);
        }
    }
    ub = sqrt(ub) * scale;
    return ub;
}



/*!
Euclidean distance between two sequences of values, can differ in length.

If the two series differ in length, compare the last element of the shortest series
to the remaining elements in the longer series. This is compatible with Euclidean
distance being used as an upper bound for DTW.

@param s1 : Sequence of numbers.
@param s2 : Sequence of numbers.
@return Euclidean distance
*/
seq_t euclidean_distance_euclidean(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2) {
    int status = 0;
    seq_t scale = ed_scale_ndim(s1, l1, s2, l2, 1, l1 + l2 + 1, &status);
    if (status == 1) return NAN;
    if (status == 2) return INFINITY;
    seq_t inv_scale = scale == 1.0 ? 1.0 : 1.0 / scale;
    idx_t n = MIN(l1, l2);
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        ub += fabs((s1[i] - s2[i]) * inv_scale);
    }
    // If the two series differ in length, compare the last element of the shortest series
    // to the remaining elements in the longer series
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            ub += fabs((s1[i] - s2[n-1]) * inv_scale);
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            ub += fabs((s1[n-1] - s2[i]) * inv_scale);
        }
    }
    return ub * scale;
}


seq_t euclidean_distance_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                seq_t inv_scale) {
    idx_t n = MIN(l1, l2);
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        ub += SEDIST_SCALED(s1[i], s2[i], inv_scale);
    }
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            ub += SEDIST_SCALED(s1[i], s2[n-1], inv_scale);
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            ub += SEDIST_SCALED(s1[n-1], s2[i], inv_scale);
        }
    }
    return sqrt(ub);
}


seq_t euclidean_distance_euclidean_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                          seq_t inv_scale) {
    idx_t n = MIN(l1, l2);
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        ub += fabs((s1[i] - s2[i]) * inv_scale);
    }
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            ub += fabs((s1[i] - s2[n-1]) * inv_scale);
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            ub += fabs((s1[n-1] - s2[i]) * inv_scale);
        }
    }
    return ub;
}


seq_t euclidean_distance_ndim_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                     int ndim, seq_t inv_scale) {
    idx_t n = MIN(l1, l2);
    idx_t idx;
    seq_t d;
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        idx = i*ndim;
        d = 0;
        for (int dim=0; dim<ndim; dim++) {
            d += SEDIST_SCALED(s1[idx + dim], s2[idx + dim], inv_scale);
        }
        ub += d;
    }
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[idx + dim], s2[(n-1)*ndim], inv_scale);
            }
            ub += d;
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[(n-1)*ndim], s2[idx + dim], inv_scale);
            }
            ub += d;
        }
    }
    return sqrt(ub);
}


seq_t euclidean_distance_ndim_euclidean_scaled(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2,
                                               int ndim, seq_t inv_scale) {
    idx_t n = MIN(l1, l2);
    idx_t idx;
    seq_t d;
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        idx = i*ndim;
        d = 0;
        for (int dim=0; dim<ndim; dim++) {
            d += SEDIST_SCALED(s1[idx + dim], s2[idx + dim], inv_scale);
        }
        ub += sqrt(d);
    }
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[idx + dim], s2[(n-1)*ndim], inv_scale);
            }
            ub += sqrt(d);
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[(n-1)*ndim], s2[idx + dim], inv_scale);
            }
            ub += sqrt(d);
        }
    }
    return ub;
}



/*!
Euclidean distance between two sequences of values, can differ in length.

If the two series differ in length, compare the last element of the shortest series
to the remaining elements in the longer series. This is compatible with Euclidean
distance being used as an upper bound for DTW.
The sequences represent a sequence of n-dimensional vectors. The array is
assumed to be c-contiguous with as 1st dimension the sequence and the
2nd dimension the n-dimensional vector.

@param s1 : Sequence of numbers.
@param s2 : Sequence of numbers.
@return Euclidean distance
*/
seq_t euclidean_distance_ndim(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2, int ndim) {
    int status = 0;
    seq_t scale = ed_scale_ndim(s1, l1, s2, l2, ndim, l1 + l2 + 1, &status);
    if (status == 1) return NAN;
    if (status == 2) return INFINITY;
    seq_t inv_scale = scale == 1.0 ? 1.0 : 1.0 / scale;
    idx_t n = MIN(l1, l2);
    idx_t idx;
    seq_t d;
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        idx = i*ndim;
        d = 0;
        for (int dim=0; dim<ndim; dim++) {
            d += SEDIST_SCALED(s1[idx + dim], s2[idx + dim], inv_scale);
        }
        ub += d;
    }
    // If the two series differ in length, compare the last element of the shortest series
    // to the remaining elements in the longer series
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[idx + dim], s2[(n-1)*ndim], inv_scale);
            }
            ub += d;
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[(n-1)*ndim], s2[idx + dim], inv_scale);
            }
            ub += d;
        }
    }
    ub = sqrt(ub) * scale;
    return ub;
}



/*!
Euclidean distance between two sequences of values, can differ in length.

If the two series differ in length, compare the last element of the shortest series
to the remaining elements in the longer series. This is compatible with Euclidean
distance being used as an upper bound for DTW.
The sequences represent a sequence of n-dimensional vectors. The array is
assumed to be c-contiguous with as 1st dimension the sequence and the
2nd dimension the n-dimensional vector.

@param s1 : Sequence of numbers.
@param s2 : Sequence of numbers.
@return Euclidean distance
*/
seq_t euclidean_distance_ndim_euclidean(seq_t *s1, idx_t l1, seq_t *s2, idx_t l2, int ndim) {
    int status = 0;
    seq_t scale = ed_scale_ndim(s1, l1, s2, l2, ndim, l1 + l2 + 1, &status);
    if (status == 1) return NAN;
    if (status == 2) return INFINITY;
    seq_t inv_scale = scale == 1.0 ? 1.0 : 1.0 / scale;
    idx_t n = MIN(l1, l2);
    idx_t idx;
    seq_t d;
    seq_t ub = 0;
    for (idx_t i=0; i<n; i++) {
        idx = i*ndim;
        d = 0;
        for (int dim=0; dim<ndim; dim++) {
            d += SEDIST_SCALED(s1[idx + dim], s2[idx + dim], inv_scale);
        }
        d = sqrt(d);
        ub += d;
    }
    // If the two series differ in length, compare the last element of the shortest series
    // to the remaining elements in the longer series
    if (l1 > l2) {
        for (idx_t i=n; i<l1; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[idx + dim], s2[(n-1)*ndim], inv_scale);
            }
            d = sqrt(d);
            ub += d;
        }
    } else if (l1 < l2) {
        for (idx_t i=n; i<l2; i++) {
            idx = i*ndim;
            d = 0;
            for (int dim=0; dim<ndim; dim++) {
                d += SEDIST_SCALED(s1[(n-1)*ndim], s2[idx + dim], inv_scale);
            }
            d = sqrt(d);
            ub += d;
        }
    }
    return ub * scale;
}
