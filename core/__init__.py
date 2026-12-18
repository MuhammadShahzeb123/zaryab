"""PC Optimum member-data collector - core package.

Pipeline:  accounts -> Collector -> ChallengeSolver (swappable) -> MemberRecord -> output.
See ../README.md for the architecture and how to swap the Akamai solver.
"""
