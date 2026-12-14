from setuptools import Distribution, setup
from wheel.bdist_wheel import bdist_wheel as _bdist_wheel


class BinaryDistribution(Distribution):
    """The wheel embeds a native shared library, so it is platform specific."""

    def has_ext_modules(self):
        return True


class bdist_wheel(_bdist_wheel):
    """Tag the wheel as py3-none-<platform>; ctypes does not use the Python ABI."""

    def finalize_options(self):
        super().finalize_options()
        self.root_is_pure = False

    def get_tag(self):
        _, _, platform = super().get_tag()
        return "py3", "none", platform


setup(
    distclass=BinaryDistribution,
    cmdclass={"bdist_wheel": bdist_wheel},
)
