# -*- coding: utf-8 -*-
#pylint: disable=too-many-instance-attributes, too-many-locals, invalid-name
"""Copyright 2015 Roger R Labbe Jr.

FilterPy library.
http://github.com/rlabbe/filterpy

Documentation at:
https://filterpy.readthedocs.org

Supporting book at:
https://github.com/rlabbe/Kalman-and-Bayesian-Filters-in-Python

This is licensed under an MIT license. See the readme.MD file
for more information.
"""


from __future__ import (absolute_import, division, print_function,
                        unicode_literals)

from collections import deque

import numpy as np
from numpy import dot, zeros, eye
from scipy.linalg import inv
from filterpy.common import pretty_str

class FixedLagSmoother(object):
    """ Fixed Lag Kalman smoother.

    Computes a smoothed sequence from a set of measurements based on the
    fixed lag Kalman smoother. At time k, for a lag N, the fixed-lag smoother
    computes the state estimate for time k-N based on all measurements made
    between times k-N and k. This yields a pretty good smoothed result with
    O(N) extra computations performed for each measurement. In other words,
    if N=4 this will consume about 5x the number of computations as a
    basic Kalman filter. However, the loops contain only 3 dot products, so it
    will be much faster than this sounds as the main Kalman filter loop
    involves transposes and inverses, as well as many more matrix
    multiplications.

    Implementation based on Wikipedia article as it existed on
    November 18, 2014.


    Examples
    --------

    .. code-block:: Python

        from filterpy.kalman import FixedLagSmoother
        fls = FixedLagSmoother(dim_x=2, dim_z=1)

        fls.x = np.array([[0.],
                          [.5]])

        fls.F = np.array([[1.,1.],
                          [0.,1.]])

        fls.H = np.array([[1.,0.]])

        fls.P *= 200
        fls.R *= 5.
        fls.Q *= 0.001

        zs = [...some measurements...]
        xhatsmooth, xhat = fls.smooth_batch(zs, N=4)


    See my book Kalman and Bayesian Filters in Python
    https://github.com/rlabbe/Kalman-and-Bayesian-Filters-in-Python


    References
    ----------

    Wikipedia http://en.wikipedia.org/wiki/Kalman_filter#Fixed-lag_smoother

    Simon, Dan. "Optimal State Estimation," John Wiley & Sons pp 274-8 (2006).

    |
    |

    """

    def __init__(self, dim_x, dim_z, N=None):
        """ Create a fixed lag Kalman filter smoother. You are responsible for
        setting the various state variables to reasonable values; the defaults
        below will not give you a functional filter.

        Parameters
        ----------

        dim_x : int
            Number of state variables for the Kalman filter. For example, if
            you are tracking the position and velocity of an object in two
            dimensions, dim_x would be 4.

            This is used to set the default size of P, Q, and u

        dim_z : int
            Number of of measurement inputs. For example, if the sensor
            provides you with position in (x,y), dim_z would be 2.

        N : int, optional
            If provided, the size of the lag. Not needed if you are only
            using smooth_batch() function. Required if calling smooth()
        """

        self.dim_x = dim_x
        self.dim_z = dim_z
        self.N = N

        self.x = zeros((dim_x, 1))   # state
        self.x_s = zeros((dim_x, 1)) # smoothed state
        self.P = eye(dim_x)          # uncertainty covariance
        self.Q = eye(dim_x)          # process uncertainty
        self.F = eye(dim_x)          # state transition matrix
        self.H = eye(dim_z, dim_x)   # Measurement function
        self.R = eye(dim_z)          # state uncertainty
        self.K = zeros((dim_x, 1))   # kalman gain
        self.y = zeros((dim_z, 1))
        self.B = 0.
        self.S = zeros((dim_z, dim_z))

        # identity matrix. Do not alter this.
        self._I = np.eye(dim_x)

        self.count = 0

        if N is not None:
            self.xSmooth = []

    def smooth(self, z, u=None):
        """ Smooths the measurement using a fixed lag smoother.

        On return, self.xSmooth is populated with the N previous smoothed
        estimates,  where self.xSmooth[k] is the kth time step. self.x
        merely contains the current Kalman filter output of the most recent
        measurement, and is not smoothed at all (beyond the normal Kalman
        filter processing).

        self.xSmooth grows in length on each call. If you run this 1 million
        times, it will contain 1 million elements. Sure, we could minimize
        this, but then this would make the caller's code much more cumbersome.

        This also means that you cannot use this filter to track more than
        one data set; as data will be hopelessly intermingled. If you want
        to filter something else, create a new FixedLagSmoother object.

        Parameters
        ----------

        z : ndarray or scalar
            measurement to be smoothed


        u : ndarray, optional
            If provided, control input to the filter
        """

        # take advantage of the fact that np.array are assigned by reference.
        H = self.H
        R = self.R
        F = self.F
        P = self.P
        x = self.x
        Q = self.Q
        B = self.B
        N = self.N

        k = self.count

        # predict step of normal Kalman filter
        x_pre = dot(F, x)
        if u is not None:
            x_pre += dot(B, u)

        P = dot(F, P).dot(F.T) + Q

        # update step of normal Kalman filter
        self.y = z - dot(H, x_pre)

        self.S = dot(H, P).dot(H.T) + R
        SI = inv(self.S)

        K = dot(P, H.T).dot(SI)

        x = x_pre + dot(K, self.y)

        I_KH = self._I - dot(K, H)
        P = dot(I_KH, P).dot(I_KH.T) + dot(K, R).dot(K.T)

        self.xSmooth.append(x_pre.copy())

        #compute invariants
        HTSI = dot(H.T, SI)
        F_LH = (F - dot(K, H)).T

        if k >= N:
            PS = P.copy() # smoothed P for step i
            for i in range(N):
                K = dot(PS, HTSI)  # smoothed gain
                PS = dot(PS, F_LH) # smoothed covariance

                si = k-i
                self.xSmooth[si] = self.xSmooth[si] + dot(K, self.y)
        else:
            # Some sources specify starting the fix lag smoother only
            # after N steps have passed, some don't. I am getting far
            # better results by starting only at step N.
            self.xSmooth[k] = x.copy()

        self.count += 1
        self.x = x
        self.P = P

    def smooth_batch(self, zs, N, us=None):
        """ batch smooths the set of measurements using a fixed lag smoother.
        I consider this function a somewhat pedalogical exercise; why would
        you not use a RTS smoother if you are able to batch process your data?
        Hint: RTS is a much better smoother, and faster besides. Use it.

        This is a batch processor, so it does not alter any of the object's
        data. In particular, self.x is NOT modified. All date is returned
        by the function.

        Parameters
        ----------


        zs : ndarray of measurements

            iterable list (usually ndarray, but whatever works for you) of
            measurements that you want to smooth, one per time step.

        N : int
           size of fixed lag in time steps

        us : ndarray, optional

            If provided, control input to the filter for each time step


        Returns
        -------

        (xhat_smooth, xhat) : ndarray, ndarray

            xhat_smooth is the output of the N step fix lag smoother
            xhat is the filter output of the standard Kalman filter
        """

        # take advantage of the fact that np.array are assigned by reference.
        H = self.H
        R = self.R
        F = self.F
        P = self.P
        x = self.x
        Q = self.Q
        B = self.B

        if x.ndim == 1:
            xSmooth = zeros((len(zs), self.dim_x))
            xhat = zeros((len(zs), self.dim_x))
        else:
            xSmooth = zeros((len(zs), self.dim_x, 1))
            xhat = zeros((len(zs), self.dim_x, 1))
        for k, z in enumerate(zs):

            # predict step of normal Kalman filter
            x_pre = dot(F, x)
            if us is not None:
                x_pre += dot(B, us[k])

            P = dot(F, P).dot(F.T) + Q

            # update step of normal Kalman filter
            y = z - dot(H, x_pre)

            S = dot(H, P).dot(H.T) + R
            SI = inv(S)

            K = dot(P, H.T).dot(SI)

            x = x_pre + dot(K, y)

            I_KH = self._I - dot(K, H)
            P = dot(I_KH, P).dot(I_KH.T) + dot(K, R).dot(K.T)

            xhat[k] = x.copy()
            xSmooth[k] = x_pre.copy()

            #compute invariants
            HTSI = dot(H.T, SI)
            F_LH = (F - dot(K, H)).T

            if k >= N:
                PS = P.copy() # smoothed P for step i
                for i in range(N):
                    K = dot(PS, HTSI)  # smoothed gain
                    PS = dot(PS, F_LH) # smoothed covariance

                    si = k-i
                    xSmooth[si] = xSmooth[si] + dot(K, y)
            else:
                # Some sources specify starting the fix lag smoother only
                # after N steps have passed, some don't. I am getting far
                # better results by starting only at step N.
                xSmooth[k] = xhat[k]

        return xSmooth, xhat

    def __repr__(self):
        return '\n'.join([
            'FixedLagSmoother object',
            pretty_str('dim_x', self.x),
            pretty_str('dim_z', self.x),
            pretty_str('N', self.N),
            pretty_str('x', self.x),
            pretty_str('x_s', self.x_s),
            pretty_str('P', self.P),
            pretty_str('F', self.F),
            pretty_str('Q', self.Q),
            pretty_str('R', self.R),
            pretty_str('H', self.H),
            pretty_str('K', self.K),
            pretty_str('y', self.y),
            pretty_str('S', self.S),
            pretty_str('B', self.B),
            ])


class StreamingFixedLagSmoother(object):
    """ Fixed lag Kalman smoother for unbounded streams with O(N) memory.

    This is the streaming counterpart of :class:``FixedLagSmoother``. It
    produces exactly the same smoothed sequence as
    :meth:``FixedLagSmoother.smooth_batch`` (and ``smooth()``),
    item for item, but retains only the lag window instead of every smoothed
    state. With ``FixedLagSmoother``, processing 85,000 measurements
    leaves 85,000 states in the process; here the retained state is bounded
    by the lag N regardless of how many measurements have been processed.

    Semantics:

    * A smoothed state for time t is *final* once the measurement at time
      t+N-1 has been processed, because no future measurement can revise it.
      At that point ``update()`` emits it and it is evicted from
      memory. Values emitted to the consumer are copies; they are not
      retained by the smoother.
    * States inside the lag window (the most recent N-1 steps) continue to
      be revised in place as new measurements arrive, exactly like the
      batch smoother revises its tail.
    * If the input stops, call ``flush()`` to settle the tail: the
      remaining window is emitted in time order and the smoother is closed.
      These tail values have received fewer than N revisions, which is
      precisely what the offline batch smoother leaves in its last
      min(N, n) entries, so the concatenation of everything emitted still
      equals the offline result item for item.
    * ``checkpoint()`` / ``restore()`` allow the stream to be
      suspended and resumed (including in another process, via pickle) with
      results identical to an uninterrupted run.

    Memory use is bounded by the lag window: at most N state vectors of
    dimension dim_x plus the filter matrices. ``buffered_bytes()``
    reports the number of bytes currently retained in the window.


    Examples
    --------

    .. code-block:: Python

        from filterpy.kalman import StreamingFixedLagSmoother

        fls = StreamingFixedLagSmoother(dim_x=2, dim_z=1, N=8)

        fls.x = np.array([[0.],
                          [.5]])

        fls.F = np.array([[1.,1.],
                          [0.,1.]])

        fls.H = np.array([[1.,0.]])

        fls.P *= 200
        fls.R *= 5.
        fls.Q *= 0.001

        for z in zs:
            emitted = fls.update(z)
            if emitted is not None:
                t, x_smooth = emitted
                consume(t, x_smooth)     # hand final state downstream

        for t, x_smooth in fls.flush():  # data stopped: settle the tail
            consume(t, x_smooth)


    References
    ----------

    Wikipedia http://en.wikipedia.org/wiki/Kalman_filter#Fixed-lag_smoother

    Simon, Dan. "Optimal State Estimation," John Wiley & Sons pp 274-8 (2006).
    """

    def __init__(self, dim_x, dim_z, N):
        """ Create a streaming fixed lag Kalman smoother. You are responsible
        for setting the various state variables to reasonable values; the
        defaults below will not give you a functional filter.

        Parameters
        ----------

        dim_x : int
            Number of state variables for the Kalman filter. For example, if
            you are tracking the position and velocity of an object in two
            dimensions, dim_x would be 4.

        dim_z : int
            Number of of measurement inputs. For example, if the sensor
            provides you with position in (x,y), dim_z would be 2.

        N : int
            Size of the fixed lag in time steps. Must be >= 1.
        """

        if N < 1:
            raise ValueError('N must be >= 1')

        self.dim_x = dim_x
        self.dim_z = dim_z
        self.N = N

        self.x = zeros((dim_x, 1))   # state
        self.P = eye(dim_x)          # uncertainty covariance
        self.Q = eye(dim_x)          # process uncertainty
        self.F = eye(dim_x)          # state transition matrix
        self.H = eye(dim_z, dim_x)   # Measurement function
        self.R = eye(dim_z)          # state uncertainty
        self.K = zeros((dim_x, 1))   # kalman gain
        self.y = zeros((dim_z, 1))
        self.B = 0.
        self.S = zeros((dim_z, dim_z))

        # identity matrix. Do not alter this.
        self._I = np.eye(dim_x)

        self.count = 0

        # Lag window: smoothed states that may still be revised. Entry j
        # holds the smoothed state for time self._window_start + j. States
        # are evicted (emitted) as soon as they are final, so this never
        # holds more than N entries.
        self._window = deque()
        self._window_start = 0

        # Set by flush(); no further input is accepted afterwards.
        self._closed = False

    def update(self, z, u=None):
        """ Incorporate one measurement.

        Parameters
        ----------

        z : ndarray or scalar
            measurement for this time step

        u : ndarray, optional
            If provided, control input to the filter


        Returns
        -------

        (t, x_smooth) or None
            Once enough measurements have arrived, each call finalizes the
            smoothed state for time t = count - N + 1 and returns it along
            with its time index. The returned array is a copy owned by the
            caller; the smoother does not retain it. Returns None during
            the first N-1 steps, while no state is final yet.
        """

        if self._closed:
            raise RuntimeError('smoother has been flushed; no further input '
                               'is accepted')

        # take advantage of the fact that np.array are assigned by reference.
        H = self.H
        R = self.R
        F = self.F
        P = self.P
        x = self.x
        Q = self.Q
        B = self.B
        N = self.N

        k = self.count

        # predict step of normal Kalman filter
        x_pre = dot(F, x)
        if u is not None:
            x_pre += dot(B, u)

        P = dot(F, P).dot(F.T) + Q

        # update step of normal Kalman filter
        self.y = z - dot(H, x_pre)

        self.S = dot(H, P).dot(H.T) + R
        SI = inv(self.S)

        K = dot(P, H.T).dot(SI)

        x = x_pre + dot(K, self.y)

        I_KH = self._I - dot(K, H)
        P = dot(I_KH, P).dot(I_KH.T) + dot(K, R).dot(K.T)

        self._window.append(x_pre.copy())

        #compute invariants
        HTSI = dot(H.T, SI)
        F_LH = (F - dot(K, H)).T

        if k >= N:
            PS = P.copy() # smoothed P for step i
            for i in range(N):
                K = dot(PS, HTSI)  # smoothed gain
                PS = dot(PS, F_LH) # smoothed covariance

                si = k-i
                self._window[si - self._window_start] += dot(K, self.y)
        else:
            # Mirror FixedLagSmoother: before the lag has elapsed, store the
            # plain filter output instead of a smoothed estimate.
            self._window[k - self._window_start] = x.copy()

        self.count += 1
        self.x = x
        self.P = P

        # The state for time t is final once step t+N-1 is processed, so
        # after step k every index <= k-N+1 can be handed downstream. At
        # most one index becomes final per step.
        if self._window and self._window_start <= k - N + 1:
            t = self._window_start
            x_final = self._window.popleft()
            self._window_start += 1
            return t, x_final

        return None

    def update_many(self, zs, us=None):
        """ Incorporate a batch of measurements.

        Feeding the same time series in different batchings yields exactly
        the same outputs as calling ``update()`` once per measurement.

        Parameters
        ----------

        zs : iterable of measurements
            measurements to be smoothed, one per time step

        us : iterable, optional
            If provided, control input to the filter for each time step


        Returns
        -------

        list of (t, x_smooth)
            The states finalized while processing this batch, in time order.
        """

        emitted = []
        if us is None:
            us = [None] * len(zs)
        for z, u in zip(zs, us):
            result = self.update(z, u)
            if result is not None:
                emitted.append(result)
        return emitted

    def flush(self):
        """ Settle the tail after the input has stopped.

        Emits every state still in the lag window, in time order, and closes
        the smoother: subsequent ``update()`` calls raise RuntimeError.
        These tail states received fewer than N revisions; they are identical
        to the last min(N, count) entries produced by the offline batch
        smoother, so the full emitted sequence matches the offline result
        item for item.

        Returns
        -------

        list of (t, x_smooth)
            The remaining smoothed states, in time order. The returned
            arrays are copies owned by the caller.
        """

        if self._closed:
            return []

        self._closed = True
        emitted = []
        t = self._window_start
        while self._window:
            emitted.append((t, self._window.popleft()))
            t += 1
        self._window_start = t
        return emitted

    def buffered_bytes(self):
        """ Number of bytes currently retained in the lag window.

        Bounded by N * dim_x * 8 bytes for float64 data, independent of how
        many measurements have been processed.
        """

        return sum(w.nbytes for w in self._window)

    def __len__(self):
        """ Number of states currently retained in the lag window. """

        return len(self._window)

    def checkpoint(self):
        """ Capture the complete smoother state for later resumption.

        The returned dict contains only numpy arrays and scalars, so it can
        be pickled to disk. Restoring it with ``restore()`` and
        continuing to feed the same input yields results identical to an
        uninterrupted run.
        """

        return {
            'dim_x': self.dim_x,
            'dim_z': self.dim_z,
            'N': self.N,
            'x': self.x.copy(),
            'P': self.P.copy(),
            'Q': self.Q.copy(),
            'F': self.F.copy(),
            'H': self.H.copy(),
            'R': self.R.copy(),
            'B': np.asarray(self.B).copy(),
            'K': self.K.copy(),
            'y': self.y.copy(),
            'S': self.S.copy(),
            'count': self.count,
            'window_start': self._window_start,
            'window': [w.copy() for w in self._window],
            'closed': self._closed,
        }

    @classmethod
    def restore(cls, state):
        """ Recreate a smoother from a dict produced by ``checkpoint()``. """

        fls = cls(state['dim_x'], state['dim_z'], state['N'])
        fls.x = state['x'].copy()
        fls.P = state['P'].copy()
        fls.Q = state['Q'].copy()
        fls.F = state['F'].copy()
        fls.H = state['H'].copy()
        fls.R = state['R'].copy()
        fls.B = state['B'].copy()
        fls.K = state['K'].copy()
        fls.y = state['y'].copy()
        fls.S = state['S'].copy()
        fls.count = state['count']
        fls._window = deque(w.copy() for w in state['window'])
        fls._window_start = state['window_start']
        fls._closed = state['closed']
        return fls

    def __repr__(self):
        return '\n'.join([
            'StreamingFixedLagSmoother object',
            pretty_str('dim_x', self.dim_x),
            pretty_str('dim_z', self.dim_z),
            pretty_str('N', self.N),
            pretty_str('count', self.count),
            pretty_str('x', self.x),
            pretty_str('P', self.P),
            pretty_str('F', self.F),
            pretty_str('Q', self.Q),
            pretty_str('R', self.R),
            pretty_str('H', self.H),
            pretty_str('K', self.K),
            pretty_str('y', self.y),
            pretty_str('S', self.S),
            pretty_str('B', self.B),
            ])
